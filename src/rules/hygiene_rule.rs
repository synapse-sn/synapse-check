//! 코드 위생(Hygiene) 규칙: 디버그 출력 잔존(`console.log`/`dbg!`) 등 프로젝트 정책 검사

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::{LanguageKind, ParsedUnit};
use crate::rules::FileCheckRule;

pub struct HygieneRule;

impl FileCheckRule for HygieneRule {
    fn category(&self) -> RuleCategory {
        RuleCategory::Hygiene
    }

    fn check_file(&self, unit: &ParsedUnit) -> Vec<Diagnostic> {
        if unit.content.is_empty() || unit.lang == LanguageKind::NativeBinary {
            return Vec::new();
        }
        // CLI/테스트/벤치마크 파일은 디버그 출력 허용
        let is_cli_or_test = unit.rel_path.contains("test")
            || unit.rel_path.contains("bench")
            || unit.rel_path.ends_with("cli.ts")
            || unit.rel_path.ends_with("main.rs");
        if is_cli_or_test {
            return Vec::new();
        }

        let mut diags = Vec::new();
        for (idx, raw_line) in unit.content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with('*') {
                continue;
            }
            // 문자열 리터럴 내부의 `"dbg!("` / `"console.log("` 패턴은 오탐 방지
            let code_only = mask_quoted_strings(trimmed);

            let matched = match unit.lang {
                LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte => {
                    code_only.contains("console.log(").then_some("HYG001: 디버그용 console.log()가 남아 있습니다.")
                }
                LanguageKind::Rust => {
                    code_only.contains("dbg!(").then_some("HYG002: 디버그용 dbg!() 매크로가 남아 있습니다.")
                }
                LanguageKind::Java => code_only
                    .contains("System.out.println(")
                    .then_some("HYG003: 디버그용 System.out.println()이 남아 있습니다."),
                LanguageKind::CSharp => code_only
                    .contains("Console.WriteLine(")
                    .then_some("HYG004: 디버그용 Console.WriteLine()이 남아 있습니다."),
                _ => None,
            };

            if let Some(msg) = matched {
                let code = &msg[..6];
                let mut d = Diagnostic::new(
                    code,
                    RuleCategory::Hygiene,
                    Severity::Warning,
                    &unit.path,
                    Span::new(line_no, 1),
                    &msg[8..],
                );
                if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            }
        }
        diags
    }
}

/// 문자열 리터럴(`"..."` / `'...'`) 내부를 공백으로 마스킹해 코드 호출만 남김
fn mask_quoted_strings(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut in_q: Option<char> = None;
    let mut escaped = false;
    for ch in line.chars() {
        if let Some(q) = in_q {
            if escaped {
                escaped = false;
                out.push(' ');
                continue;
            }
            if ch == '\\' {
                escaped = true;
                out.push(' ');
                continue;
            }
            if ch == q {
                in_q = None;
            }
            out.push(' ');
        } else if ch == '"' || ch == '\'' {
            in_q = Some(ch);
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out
}
