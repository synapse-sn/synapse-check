//! OCP 확장 가능한 정적 규칙 엔진 (`CheckRule` 트레이트) 및 통합 실행기

pub mod contract_rule;
pub mod hygiene_rule;
pub mod security_rule;

use crate::config::{CheckConfig, RuleCategory};
use crate::diagnostic::{Diagnostic, Severity};
use crate::graph::DependencyGraph;
use crate::parsers::ParsedUnit;
use crate::pool;

/// 단일 파일 단위 정적 검증 규칙 트레이트 (OCP: 새 규칙 추가 시 기존 엔진 무수정)
pub trait FileCheckRule: Send + Sync {
    fn category(&self) -> RuleCategory;
    fn check_file(&self, unit: &ParsedUnit) -> Vec<Diagnostic>;
}

/// 모든 활성 규칙(구문, 의존성 DAG, 보안, 위생, 크로스-언어 계약)을 멀티스레드 병렬 실행
pub fn run_tier1_rules(
    units: &[ParsedUnit],
    graph: &DependencyGraph,
    cfg: &CheckConfig,
) -> Vec<Diagnostic> {
    let sec_enabled = cfg.is_category_enabled(RuleCategory::Security);
    let hyg_enabled = cfg.is_category_enabled(RuleCategory::Hygiene);

    // 1~2) 파일 단위 구문·보안·위생 규칙을 멀티스레드 병렬 실행
    let per_unit: Vec<Vec<Diagnostic>> = pool::parallel_map(units, cfg.threads, |u| {
        let mut local = Vec::new();
        for d in &u.syntax_diagnostics {
            if cfg.is_category_enabled(d.category) && !is_suppressed(u, d, cfg) {
                local.push(d.clone());
            }
        }
        if sec_enabled {
            for d in security_rule::SecurityRule.check_file(u) {
                if !is_suppressed(u, &d, cfg) {
                    local.push(d);
                }
            }
        }
        if hyg_enabled {
            for d in hygiene_rule::HygieneRule.check_file(u) {
                if !is_suppressed(u, &d, cfg) {
                    local.push(d);
                }
            }
        }
        local
    });

    let mut all: Vec<Diagnostic> = per_unit.into_iter().flatten().collect();

    // 3) 의존성 DAG 규칙 (깨진 상대 Import · 순환 의존성)
    if cfg.is_category_enabled(RuleCategory::Import) {
        all.extend(graph.broken_import_diags.iter().cloned());
        all.extend(graph.cycle_diags.iter().cloned());
    }

    // 4) 크로스-언어 계약 검증 (Tauri IPC & Bun FFI)
    if cfg.is_category_enabled(RuleCategory::Contract) {
        all.extend(contract_rule::check_cross_language_contracts(units));
    }

    all
}

/// `// synapse-ignore` 마커 및 학습된 WARN 억제 규칙 반영 (보안/구문/소유권 ERROR는 자동 완화 불가)
pub fn is_suppressed(unit: &ParsedUnit, diag: &Diagnostic, cfg: &CheckConfig) -> bool {
    // 1) 인라인 주석 `synapse-ignore` 체크 (해당 줄 또는 직전 줄)
    for (line_no, rule_tag) in &unit.ignore_markers {
        if (*line_no == diag.span.line || *line_no + 1 == diag.span.line)
            && (rule_tag == "ALL" || rule_tag == &diag.rule_id)
        {
            return true;
        }
    }
    // 2) 자기 개선으로 학습된 WARN 억제 규칙 (ERROR는 절대 자동 억제 금지)
    if diag.severity == Severity::Warning && cfg.muted_warn_rules.iter().any(|r| r == &diag.rule_id) {
        return true;
    }
    false
}
