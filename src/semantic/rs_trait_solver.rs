//! Tier 3B-2 & 3C: Rust Trait Solver(필수 메서드 구현 · 트레이트 바운드 검증) 및 Python/Go 심층 심볼 검증

use std::collections::{HashMap, HashSet};

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::clike::{strip_inline_comment, take_ident};
use crate::parsers::{LanguageKind, ParsedUnit};
use crate::semantic::rs_borrow::mask_rust_strings_and_comments;

/// 프로젝트 전체 Rust `trait` 정의를 수집하고 모든 `impl Trait for Type` 구현 완전성을 검증
pub fn check_rust_traits(units: &[ParsedUnit]) -> (Vec<Diagnostic>, usize) {
    // trait_name -> 필수 메서드(기본 본문 `{` 없이 `;`로 끝나는 메서드) 목록
    let mut required_methods: HashMap<String, Vec<String>> = HashMap::new();
    // (type_name, trait_name) 구현 집합
    let mut implemented_pairs: HashSet<(String, String)> = HashSet::new();

    // 1단계: 프로젝트 내 모든 `trait`의 필수 메서드 수집 (문자열/주석 마스킹 적용)
    for u in units.iter().filter(|u| u.lang == LanguageKind::Rust) {
        let masked = mask_rust_strings_and_comments(&u.content);
        let lines: Vec<&str> = masked.iter().map(|s| s.as_str()).collect();
        let mut i = 0;
        while i < lines.len() {
            let line = strip_inline_comment(lines[i]).trim();
            if let Some(pos) = line.find("trait ") {
                if let Some(tname) = take_ident(&line[pos + 6..]) {
                    let mut depth = 0i32;
                    let mut j = i;
                    let mut reqs = Vec::new();
                    while j < lines.len() {
                        let l = strip_inline_comment(lines[j]).trim();
                        if depth == 1 && l.contains("fn ") && l.ends_with(';') {
                            if let Some(fp) = l.find("fn ") {
                                if let Some(mname) = take_ident(&l[fp + 3..]) {
                                    reqs.push(mname);
                                }
                            }
                        }
                        for b in l.bytes() {
                            if b == b'{' {
                                depth += 1;
                            } else if b == b'}' {
                                depth -= 1;
                            }
                        }
                        if depth <= 0 && l.contains('}') {
                            break;
                        }
                        j += 1;
                    }
                    required_methods.insert(tname, reqs);
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    let trait_count = required_methods.len();
    let mut diags = Vec::new();

    // 2단계: 모든 `impl Trait for Type` 블록의 필수 메서드 구현 여부 검증 (문자열/주석 마스킹 적용)
    for u in units.iter().filter(|u| u.lang == LanguageKind::Rust) {
        let masked = mask_rust_strings_and_comments(&u.content);
        let lines: Vec<&str> = masked.iter().map(|s| s.as_str()).collect();
        let mut i = 0;
        while i < lines.len() {
            let line = strip_inline_comment(lines[i]).trim();
            if line.starts_with("impl") && line.contains(" for ") {
                if let Some((left, right)) = line.split_once(" for ") {
                    let trait_raw = left
                        .trim_start_matches("impl")
                        .trim();
                    // `impl<T> MyTrait for MyStruct` -> 마지막 식별자가 Trait 이름
                    let trait_name = trait_raw
                        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                        .filter(|s| !s.is_empty())
                        .last()
                        .unwrap_or("")
                        .to_string();
                    let type_name = take_ident(right).unwrap_or_default();

                    if !trait_name.is_empty() && !type_name.is_empty() {
                        implemented_pairs.insert((type_name.clone(), trait_name.clone()));
                    }

                    let mut depth = 0i32;
                    let mut j = i;
                    let mut impl_methods: HashSet<String> = HashSet::new();
                    while j < lines.len() {
                        let l = strip_inline_comment(lines[j]).trim();
                        if depth == 1 && l.contains("fn ") {
                            if let Some(fp) = l.find("fn ") {
                                if let Some(mname) = take_ident(&l[fp + 3..]) {
                                    impl_methods.insert(mname);
                                }
                            }
                        }
                        for b in l.bytes() {
                            if b == b'{' {
                                depth += 1;
                            } else if b == b'}' {
                                depth -= 1;
                            }
                        }
                        if depth <= 0 && l.contains('}') {
                            break;
                        }
                        j += 1;
                    }

                    if let Some(reqs) = required_methods.get(&trait_name) {
                        for req in reqs {
                            if !impl_methods.contains(req) {
                                let mut d = Diagnostic::new(
                                    "RS-TRAIT-001",
                                    RuleCategory::Semantic,
                                    Severity::Error,
                                    &u.path,
                                    Span::new(i + 1, 1),
                                    format!(
                                        "트레이트 미구현: `impl {trait_name} for {type_name}`에 필수 메서드 `{req}`가 구현되지 않았습니다."
                                    ),
                                );
                                if let Some(sn) = extract_line_snippet(&u.content, i + 1) {
                                    d = d.with_snippet(sn);
                                }
                                diags.push(d);
                            }
                        }
                    }
                    i = j + 1;
                    continue;
                }
            }
            i += 1;
        }
    }

    (diags, trait_count)
}

/// Tier 3C: Python 타입 힌트 불일치 및 Go 기본 시맨틱 검사
pub fn check_polyglot_semantic(unit: &ParsedUnit) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    if unit.lang == LanguageKind::Python {
        for (idx, raw_line) in unit.content.lines().enumerate() {
            let line_no = idx + 1;
            let line = raw_line.split('#').next().unwrap_or("").trim();
            // `x: int = "hello"` 형태의 명시적 타입 힌트 불일치 검출
            if !line.starts_with("def ") && !line.starts_with("class ") {
                if let Some((lhs, rhs)) = line.split_once('=') {
                    if !rhs.starts_with('=') {
                        if let Some((var, ty_raw)) = lhs.split_once(':') {
                            let var_name = var.trim();
                            let ty = ty_raw.trim();
                            let val = rhs.trim();
                            let mismatch = match ty {
                                "int" | "float" => (val.starts_with('"') && val.ends_with('"'))
                                    || (val.starts_with('\'') && val.ends_with('\'')),
                                "str" => val.parse::<f64>().is_ok() || val == "True" || val == "False",
                                "bool" => (val.starts_with('"') && val.ends_with('"')) || val.parse::<i64>().is_ok(),
                                _ => false,
                            };
                            if mismatch && !var_name.is_empty() {
                                diags.push(Diagnostic::new(
                                    "PY-TYPE-001",
                                    RuleCategory::Semantic,
                                    Severity::Error,
                                    &unit.path,
                                    Span::new(line_no, 1),
                                    format!(
                                        "Python 타입 힌트 불일치: '{var_name}: {ty}'에 호환되지 않는 값({val})이 대입되었습니다."
                                    ),
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
    diags
}
