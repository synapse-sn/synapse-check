//! 진단 결과 출력 리포터 (컬러 터미널 스니펫 · JSON · GitHub SARIF 2.1.0, 외부 serde 0개)

use std::fmt::Write as _;

use crate::diagnostic::Severity;
use crate::CheckReport;

/// 출력 형식
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutputFormat {
    Terminal,
    Json,
    Sarif,
}

pub fn format_report(report: &CheckReport, format: OutputFormat, quiet: bool) -> String {
    match format {
        OutputFormat::Terminal => format_terminal(report, quiet),
        OutputFormat::Json => format_json(report),
        OutputFormat::Sarif => format_sarif(report),
    }
}

fn format_terminal(report: &CheckReport, quiet: bool) -> String {
    let mut out = String::new();
    for d in &report.diagnostics {
        let sev_tag = match d.severity {
            Severity::Error => "\x1b[31mERROR\x1b[0m",
            Severity::Warning => "\x1b[33mWARN \x1b[0m",
            Severity::Info => "\x1b[36mINFO \x1b[0m",
        };
        let _ = writeln!(
            out,
            "[{sev_tag}] \x1b[1m{}\x1b[0m ({}) {}:{}:{}",
            d.rule_id,
            d.category.as_str(),
            d.file.display(),
            d.span.line,
            d.span.col
        );
        let _ = writeln!(out, "  -> {}", d.message);
        if let Some(sn) = &d.snippet {
            let _ = writeln!(out, "  \x1b[90m{:>4} | {}\x1b[0m", d.span.line, sn);
        }
        if let Some(h) = &d.hint {
            let _ = writeln!(out, "  \x1b[36m힌트:\x1b[0m {h}");
        }
    }

    if !quiet {
        let status = if report.has_errors() {
            "\x1b[31m실패\x1b[0m"
        } else {
            "\x1b[32m통과\x1b[0m"
        };
        let _ = writeln!(
            out,
            "\n[Synapse Check] {status} | 파일 {}개 (캐시 적중 {}개) | 오류 {}건 · 경고 {}건 | {}ms | 외부의존성 0개",
            report.total_files,
            report.cached_files,
            report.error_count(),
            report.warning_count(),
            report.duration_ms
        );
        if report.semantic.dts_packages_indexed > 0 || report.semantic.rs_traits_indexed > 0 {
            let _ = writeln!(
                out,
                "  └ 심층 인덱스: .d.ts 패키지 {}개(심볼 {}개, 캐시={}) | Rust 트레이트 {}개",
                report.semantic.dts_packages_indexed,
                report.semantic.dts_symbols_indexed,
                if report.semantic.dts_cache_hit { "적중" } else { "구축" },
                report.semantic.rs_traits_indexed
            );
        }
        if report.trend.speed_anomaly_detected || report.trend.quality_drift_detected {
            let _ = writeln!(out, "  └ \x1b[33m시계열 경보:\x1b[0m {}", report.trend.summary_note);
        }
    }
    out
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn format_json(report: &CheckReport) -> String {
    let mut out = String::new();
    let _ = write!(
        out,
        "{{\"ok\":{},\"totalFiles\":{},\"cachedFiles\":{},\"errors\":{},\"warnings\":{},\"durationMs\":{},\"zeroDependencies\":true,\"dtsPackages\":{},\"dtsSymbols\":{},\"rustTraits\":{},\"trend\":{{\"runs\":{},\"speedAnomaly\":{},\"qualityDrift\":{},\"note\":{}}},\"diagnostics\":[",
        !report.has_errors(),
        report.total_files,
        report.cached_files,
        report.error_count(),
        report.warning_count(),
        report.duration_ms,
        report.semantic.dts_packages_indexed,
        report.semantic.dts_symbols_indexed,
        report.semantic.rs_traits_indexed,
        report.trend.total_runs,
        report.trend.speed_anomaly_detected,
        report.trend.quality_drift_detected,
        json_esc(&report.trend.summary_note)
    );
    for (i, d) in report.diagnostics.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"ruleId\":{},\"category\":{},\"severity\":{},\"file\":{},\"line\":{},\"col\":{},\"message\":{}}}",
            json_esc(&d.rule_id),
            json_esc(d.category.as_str()),
            json_esc(d.severity.as_str()),
            json_esc(&d.file.to_string_lossy()),
            d.span.line,
            d.span.col,
            json_esc(&d.message)
        );
    }
    out.push_str("]}\n");
    out
}

fn format_sarif(report: &CheckReport) -> String {
    let mut out = String::from(
        "{\"version\":\"2.1.0\",\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"synapse-check\",\"version\":\"0.1.0\"}},\"results\":[",
    );
    for (i, d) in report.diagnostics.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(
            out,
            "{{\"ruleId\":{},\"level\":{},\"message\":{{\"text\":{}}},\"locations\":[{{\"physicalLocation\":{{\"artifactLocation\":{{\"uri\":{}}},\"region\":{{\"startLine\":{},\"startColumn\":{}}}}}}}]}}",
            json_esc(&d.rule_id),
            json_esc(d.severity.sarif_level()),
            json_esc(&d.message),
            json_esc(&d.file.to_string_lossy().replace('\\', "/")),
            d.span.line,
            d.span.col
        );
    }
    out.push_str("]}]}\n");
    out
}
