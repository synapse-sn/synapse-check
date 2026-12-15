//! Tier 2~3 심층 시맨틱 엔진:
//! - Tier 2: `node_modules` `.d.ts` 영구 심볼 인덱스 + Rust 크레이트/트레이트 심볼 인덱스
//! - Tier 3: TS/Svelte 제네릭·구조적 타입 추론, Rust NLL 소유권/대여 검사기(Borrow Checker) & Trait Solver, 다중언어 심볼 검사

pub mod rs_borrow;
pub mod rs_trait_solver;
pub mod ts_dts_index;
pub mod ts_typecheck;

use std::collections::HashMap;
use std::path::Path;

use crate::config::{CheckConfig, RuleCategory, TierLevel};
use crate::diagnostic::Diagnostic;
use crate::parsers::{LanguageKind, ParsedUnit};
use crate::pool;
use crate::rules::is_suppressed;

/// Tier 2~3 심층 시맨틱 분석 요약
#[derive(Debug, Default, Clone)]
pub struct SemanticSummary {
    pub dts_packages_indexed: usize,
    pub dts_symbols_indexed: usize,
    pub dts_cache_hit: bool,
    pub rs_traits_indexed: usize,
}

/// Tier 2~3 심층 시맨틱 검증 실행 (멀티스레드 병렬 + O(1) 억제 맵)
pub fn run_deep_semantic(
    root: &Path,
    units: &[ParsedUnit],
    cfg: &CheckConfig,
) -> (Vec<Diagnostic>, SemanticSummary) {
    let mut summary = SemanticSummary::default();
    if cfg.tier < TierLevel::Tier2Index || !cfg.is_category_enabled(RuleCategory::Semantic) {
        return (Vec::new(), summary);
    }

    let mut diags = Vec::new();
    let unit_map: HashMap<&Path, &ParsedUnit> =
        units.iter().map(|u| (u.path.as_path(), u)).collect();

    let has_ts = units.iter().any(|u| {
        matches!(
            u.lang,
            LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte
        )
    });
    let has_rs = units.iter().any(|u| u.lang == LanguageKind::Rust);

    // 1) Tier 2: TypeScript node_modules/.d.ts 영구 인덱스 로드 또는 병렬 구축
    let dts_index = if has_ts {
        let (idx, hit) =
            ts_dts_index::load_or_build_dts_index(root, cfg.rebuild_index, cfg.threads);
        summary.dts_packages_indexed = idx.package_count;
        summary.dts_symbols_indexed = idx.total_symbols();
        summary.dts_cache_hit = hit;
        idx
    } else {
        ts_dts_index::DtsSymbolIndex::default()
    };

    if cfg.tier < TierLevel::Tier3Deep {
        return (diags, summary);
    }

    // 2) Tier 3A: TypeScript / Svelte 5 심층 타입 추론 & .d.ts/제네릭 검증 (병렬)
    if has_ts {
        let ts_diags = ts_typecheck::check_ts_project(units, &dts_index, cfg.threads);
        for d in ts_diags {
            if let Some(u) = unit_map.get(d.file.as_path()) {
                if !is_suppressed(u, &d, cfg) {
                    diags.push(d);
                }
            } else {
                diags.push(d);
            }
        }
    }

    // 3) Tier 3B: Rust NLL 소유권/대여 검사기(Borrow Checker, 병렬) & Trait Solver
    if has_rs {
        let rs_units: Vec<&ParsedUnit> = units
            .iter()
            .filter(|u| u.lang == LanguageKind::Rust)
            .collect();
        let borrow_diags: Vec<Diagnostic> = pool::parallel_map(&rs_units, cfg.threads, |u| {
            rs_borrow::check_rust_borrow(u)
                .into_iter()
                .filter(|d| !is_suppressed(u, d, cfg))
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect();
        diags.extend(borrow_diags);

        let (trait_diags, trait_count) = rs_trait_solver::check_rust_traits(units);
        summary.rs_traits_indexed = trait_count;
        for d in trait_diags {
            if let Some(u) = unit_map.get(d.file.as_path()) {
                if !is_suppressed(u, &d, cfg) {
                    diags.push(d);
                }
            } else {
                diags.push(d);
            }
        }
    }

    // 4) Tier 3C: Python 타입 힌트 & Go 인터페이스/미사용 검사 (병렬)
    let poly_units: Vec<&ParsedUnit> = units
        .iter()
        .filter(|u| matches!(u.lang, LanguageKind::Python | LanguageKind::Go))
        .collect();
    if !poly_units.is_empty() {
        let poly_diags: Vec<Diagnostic> = pool::parallel_map(&poly_units, cfg.threads, |u| {
            rs_trait_solver::check_polyglot_semantic(u)
                .into_iter()
                .filter(|d| !is_suppressed(u, d, cfg))
                .collect::<Vec<_>>()
        })
        .into_iter()
        .flatten()
        .collect();
        diags.extend(poly_diags);
    }

    (diags, summary)
}
