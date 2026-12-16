//! Tier 3B-1: Rust NLL(Non-Lexical Lifetimes) 소유권 & 대여 검사기 (Borrow Checker)
//! 외부 `rustc` 없이 순수 Rust로 함수 단위 소유권/대여/수명 위반을 정적 검출:
//! - `RS-BORROW-001`: Use-After-Move (Non-Copy 값 이동 후 재사용)
//! - `RS-BORROW-002`: Aliasing XOR Mutability (활성 `&mut`/`&` 대여 충돌 및 대여 중 원본 수정)
//! - `RS-BORROW-003`: 불변 변수(`let x`) 수정 또는 `&mut x` 가변 대여
//! - `RS-BORROW-004`: Dangling Reference (로컬 변수의 참조 `&local`을 함수 밖으로 반환)

use std::collections::{HashMap, HashSet};

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::clike::{strip_inline_comment, take_ident};
use crate::parsers::ParsedUnit;

#[derive(Debug, Clone)]
struct LocalVar {
    is_mut: bool,
    is_copy: bool,
    scope_depth: usize,
    moved_at: Option<usize>,
    /// 이 변수가 다른 로컬 변수의 참조인 경우: (대상 변수명, 가변대여 여부, 선언 줄)
    borrows_from: Option<(String, bool, usize)>,
}

/// Rust 소스에서 주석(`//`, 중첩 `/* */`), 일반 문자열(`"..."`), Raw 문자열(`r#"..."#`) 내부를
/// 줄 번호를 1:1 보존하면서 공백으로 마스킹한다.
/// (문자열/테스트 픽스처 내부의 가짜 코드에 대한 `RS-BORROW-*` / `RS-TRAIT-*` 오탐 원천 차단)
pub(crate) fn mask_rust_strings_and_comments(content: &str) -> Vec<String> {
    let bytes = content.as_bytes();
    let n = bytes.len();
    let mut out = Vec::with_capacity(n);
    let mut i = 0usize;
    let mut block_depth = 0usize;
    let mut in_line_comment = false;

    while i < n {
        let ch = bytes[i];
        if ch == b'\n' {
            in_line_comment = false;
            out.push(b'\n');
            i += 1;
            continue;
        }
        if in_line_comment {
            out.push(b' ');
            i += 1;
            continue;
        }
        if block_depth > 0 {
            if ch == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                block_depth += 1;
                out.extend_from_slice(b"  ");
                i += 2;
                continue;
            }
            if ch == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                block_depth -= 1;
                out.extend_from_slice(b"  ");
                i += 2;
                continue;
            }
            out.push(b' ');
            i += 1;
            continue;
        }

        // 주석 시작
        if ch == b'/' && i + 1 < n {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                out.extend_from_slice(b"  ");
                i += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                block_depth = 1;
                out.extend_from_slice(b"  ");
                i += 2;
                continue;
            }
        }

        // Rust Raw 문자열 (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`)
        let raw_r_pos = if ch == b'r' {
            Some(i)
        } else if (ch == b'b' || ch == b'c') && i + 1 < n && bytes[i + 1] == b'r' {
            Some(i + 1)
        } else {
            None
        };
        if let Some(r_idx) = raw_r_pos {
            let prev_is_ident = i > 0 && (bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if !prev_is_ident {
                let mut j = r_idx + 1;
                let mut hashes = 0usize;
                while j < n && bytes[j] == b'#' {
                    hashes += 1;
                    j += 1;
                }
                if j < n && bytes[j] == b'"' {
                    // 시작 마커를 `""`로 치환하고 내부는 개행만 보존한 공백으로 마스킹
                    out.push(b'"');
                    j += 1;
                    while j < n {
                        if bytes[j] == b'\n' {
                            out.push(b'\n');
                            j += 1;
                            continue;
                        }
                        if bytes[j] == b'"' {
                            let mut k = 0usize;
                            while k < hashes && j + 1 + k < n && bytes[j + 1 + k] == b'#' {
                                k += 1;
                            }
                            if k == hashes {
                                out.push(b'"');
                                j += 1 + hashes;
                                break;
                            }
                        }
                        out.push(b' ');
                        j += 1;
                    }
                    i = j;
                    continue;
                }
            }
        }

        // 일반 문자열 리터럴 (`"..."`)
        if ch == b'"' {
            out.push(b'"');
            i += 1;
            while i < n {
                let c = bytes[i];
                if c == b'\n' {
                    out.push(b'\n');
                    i += 1;
                    continue;
                }
                if c == b'\\' && i + 1 < n {
                    if bytes[i + 1] == b'\n' {
                        out.push(b' ');
                        out.push(b'\n');
                    } else {
                        out.extend_from_slice(b"  ");
                    }
                    i += 2;
                    continue;
                }
                if c == b'"' {
                    out.push(b'"');
                    i += 1;
                    break;
                }
                out.push(b' ');
                i += 1;
            }
            continue;
        }

        // 문자 리터럴 (`'a'`, `'\n'`, `'\x7f'`) 스킵 (라이프타임 `'a`는 보존)
        if ch == b'\'' {
            if i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                out.extend_from_slice(b"' '");
                i += 3;
                continue;
            }
            if i + 1 < n && bytes[i + 1] == b'\\' {
                let mut j = i + 2;
                while j < n && j < i + 12 && bytes[j] != b'\'' && bytes[j] != b'\n' {
                    j += 1;
                }
                if j < n && bytes[j] == b'\'' {
                    out.extend_from_slice(b"' '");
                    i = j + 1;
                    continue;
                }
            }
        }

        out.push(ch);
        i += 1;
    }

    String::from_utf8_lossy(&out)
        .lines()
        .map(|s| s.to_string())
        .collect()
}

/// Rust 파일 내 모든 함수 본문에 대해 NLL 소유권·대여·수명 검사 수행
pub fn check_rust_borrow(unit: &ParsedUnit) -> Vec<Diagnostic> {
    let mut diags = Vec::new();
    let masked = mask_rust_strings_and_comments(&unit.content);
    let lines: Vec<&str> = masked.iter().map(|s| s.as_str()).collect();
    let mut i = 0usize;

    while i < lines.len() {
        let trimmed = strip_inline_comment(lines[i]).trim();
        if trimmed.contains("fn ") && trimmed.contains('(') {
            // 함수 시작 `{` 탐색
            let mut fn_start = i;
            let mut found_open = false;
            while fn_start < lines.len() && fn_start <= i + 8 {
                let l = strip_inline_comment(lines[fn_start]);
                if l.contains('{') {
                    found_open = true;
                    break;
                }
                if l.contains(';') {
                    break;
                }
                fn_start += 1;
            }
            if found_open {
                let mut depth = 0i32;
                let mut fn_end = fn_start;
                while fn_end < lines.len() {
                    for b in strip_inline_comment(lines[fn_end]).bytes() {
                        if b == b'{' {
                            depth += 1;
                        } else if b == b'}' {
                            depth -= 1;
                        }
                    }
                    if depth <= 0 {
                        break;
                    }
                    fn_end += 1;
                }
                let returns_ref = lines[i..=fn_start]
                    .iter()
                    .any(|l| l.contains("-> &"));
                analyze_function_body(unit, &lines, fn_start, fn_end, returns_ref, &mut diags);
                i = fn_end + 1;
                continue;
            }
        }
        i += 1;
    }

    diags
}

fn analyze_function_body(
    unit: &ParsedUnit,
    lines: &[&str],
    start_idx: usize,
    end_idx: usize,
    returns_ref: bool,
    diags: &mut Vec<Diagnostic>,
) {
    let mut locals: HashMap<String, LocalVar> = HashMap::new();
    let mut scope_depth: usize = 1;
    // NLL 핵심: 각 로컬 참조 변수가 함수 본문 내에서 마지막으로 사용되는 줄(last_use_line)을 사전 계산
    let mut last_use: HashMap<String, usize> = HashMap::new();
    for (idx, raw) in lines.iter().enumerate().take(end_idx + 1).skip(start_idx) {
        let l = strip_inline_comment(raw);
        for tok in extract_identifiers(l) {
            last_use.insert(tok, idx + 1);
        }
    }

    for (idx, raw) in lines.iter().enumerate().take(end_idx + 1).skip(start_idx + 1) {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw).trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("#[") {
            continue;
        }

        // 닫는 중괄호(`}`) 선행 처리: 스코프를 벗어난 지역 변수와 대여를 즉시 Drop
        if line.starts_with('}') {
            let closes = line.bytes().filter(|&b| b == b'}').count();
            scope_depth = scope_depth.saturating_sub(closes);
            locals.retain(|_, v| v.scope_depth <= scope_depth);
        }

        // 1) Dangling Reference 검사: `return &local;` 또는 함수 마지막 줄 `&local`
        if returns_ref {
            let ret_expr = line
                .strip_prefix("return ")
                .map(|r| r.trim_end_matches(';').trim())
                .or_else(|| (idx + 1 == end_idx && !line.ends_with(';')).then_some(line));
            if let Some(expr) = ret_expr {
                if let Some(target_rest) = expr
                    .strip_prefix("&mut ")
                    .or_else(|| expr.strip_prefix('&'))
                {
                    if let Some(target_var) = take_ident(target_rest) {
                        if let Some(lv) = locals.get(&target_var) {
                            // 매개변수가 아닌 함수 내부 `let` 로컬 변수의 참조 반환 -> Dangling Reference!
                            if lv.borrows_from.is_none() {
                                let mut d = Diagnostic::new(
                                    "RS-BORROW-004",
                                    RuleCategory::Semantic,
                                    Severity::Error,
                                    &unit.path,
                                    Span::new(line_no, 1),
                                    format!(
                                        "Dangling Reference: 함수 로컬 변수 '{target_var}'의 참조를 함수 밖으로 반환할 수 없습니다."
                                    ),
                                )
                                .with_hint("참조 대신 소유권이 있는 값 자체를 반환하거나 호출자 수명의 참조를 반환하세요.");
                                if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                                    d = d.with_snippet(sn);
                                }
                                diags.push(d);
                            }
                        }
                    }
                }
            }
        }

        // 2) `let [mut] var = expr;` 선언 처리
        if let Some(rest) = line.strip_prefix("let ") {
            let (is_mut, after_mut) = if let Some(r) = rest.strip_prefix("mut ") {
                (true, r)
            } else {
                (false, rest)
            };
            if let Some(var_name) = take_ident(after_mut) {
                if let Some((_, rhs_raw)) = after_mut.split_once('=') {
                    let rhs = rhs_raw.trim().trim_end_matches(';').trim();

                    // A) 가변 대여 `let r = &mut target;` (슬라이스 인덱싱 `&mut arr[i]` 및 필드 재대여 `&mut s.field` 제외)
                    if let Some(t_rest) = rhs.strip_prefix("&mut ") {
                        if let Some(target) = take_ident(t_rest) {
                            let after_target = t_rest[target.len()..].trim_start();
                            let is_sub_access = after_target.starts_with('[') || after_target.starts_with('.');
                            if !is_sub_access && target != var_name {
                                check_borrow_target(
                                    unit,
                                    &locals,
                                    &last_use,
                                    &target,
                                    true,
                                    line_no,
                                    diags,
                                );
                            }
                            locals.insert(
                                var_name,
                                LocalVar {
                                    is_mut: true,
                                    is_copy: false,
                                    scope_depth,
                                    moved_at: None,
                                    borrows_from: (!is_sub_access).then_some((target, true, line_no)),
                                },
                            );
                            update_scope_depth(line, &mut scope_depth, &mut locals);
                            continue;
                        }
                    }

                    // B) 불변 대여 `let r = &target;`
                    if let Some(t_rest) = rhs.strip_prefix('&') {
                        if !t_rest.starts_with("mut ") {
                            if let Some(target) = take_ident(t_rest) {
                                let is_indexed = t_rest[target.len()..].trim_start().starts_with('[');
                                if !is_indexed && target != var_name {
                                    check_borrow_target(
                                        unit,
                                        &locals,
                                        &last_use,
                                        &target,
                                        false,
                                        line_no,
                                        diags,
                                    );
                                }
                                locals.insert(
                                    var_name,
                                    LocalVar {
                                        is_mut,
                                        is_copy: true,
                                        scope_depth,
                                        moved_at: None,
                                        borrows_from: (!is_indexed).then_some((target, false, line_no)),
                                    },
                                );
                                update_scope_depth(line, &mut scope_depth, &mut locals);
                                continue;
                            }
                        }
                    }

                    // C) 이동(Move): `let b = a;` (동명 섀도잉 `let a = a;` 및 멀티라인 메서드 체인 `let b = a\n .iter()` 제외)
                    let continues_chain = !rhs_raw.trim().ends_with(';')
                        && lines
                            .iter()
                            .skip(idx + 1)
                            .take(end_idx.saturating_sub(idx))
                            .map(|l| l.trim())
                            .find(|l| !l.is_empty())
                            .is_some_and(|next| {
                                next.starts_with('.')
                                    || next.starts_with("as ")
                                    || next.starts_with('?')
                                    || next.starts_with('+')
                                    || next.starts_with('-')
                                    || next.starts_with('*')
                                    || next.starts_with('/')
                                    || next.starts_with("&&")
                                    || next.starts_with("||")
                            });

                    if is_plain_ident(rhs) && rhs != var_name && !continues_chain {
                        if let Some(src_var) = locals.get_mut(rhs) {
                            if let Some(prev_move) = src_var.moved_at {
                                report_use_after_move(unit, rhs, prev_move, line_no, diags);
                            } else if !src_var.is_copy {
                                src_var.moved_at = Some(line_no);
                            }
                        }
                    } else if rhs != var_name {
                        // `let _len = s.len();`처럼 우변 표현식 안에서 이미 이동된 변수를 사용하는 경우도 검출
                        let mut seen_rhs = HashSet::new();
                        for ident in extract_identifiers(rhs) {
                            if ident == var_name || !seen_rhs.insert(ident.clone()) {
                                continue;
                            }
                            if let Some(src_var) = locals.get(&ident) {
                                if let Some(prev_move) = src_var.moved_at {
                                    if prev_move < line_no {
                                        report_use_after_move(unit, &ident, prev_move, line_no, diags);
                                    }
                                }
                            }
                        }
                    }

                    let is_copy = infer_rust_is_copy(after_mut, rhs);
                    let is_mut_ref_type = after_mut.contains("&mut ")
                        || rhs.contains("_mut(")
                        || rhs.contains(".as_mut(")
                        || rhs.contains(".borrow_mut(")
                        || rhs.contains(".lock(")
                        || rhs.contains(".write(");
                    locals.insert(
                        var_name,
                        LocalVar {
                            is_mut: is_mut || is_mut_ref_type,
                            is_copy,
                            scope_depth,
                            moved_at: None,
                            borrows_from: None,
                        },
                    );
                    update_scope_depth(line, &mut scope_depth, &mut locals);
                    continue;
                }
            }
        }

        // 3) 기존 변수 수정 (`x = ...` 또는 `x.push(...)` 등) -> 불변성 & 활성 대여 충돌 검사
        if let Some(lhs_var) = take_ident(line) {
            let after_lhs = line[lhs_var.len()..].trim();
            let is_direct_assign = after_lhs.starts_with('=')
                && !after_lhs.starts_with("==")
                && !after_lhs.starts_with("=>");
            let is_mut_method = after_lhs.starts_with(".push")
                || after_lhs.starts_with(".clear(")
                || after_lhs.starts_with(".insert(")
                || after_lhs.starts_with(".remove(");

            if is_direct_assign || is_mut_method {
                if let Some(lv) = locals.get(&lhs_var) {
                    if !lv.is_mut {
                        let mut d = Diagnostic::new(
                            "RS-BORROW-003",
                            RuleCategory::Semantic,
                            Severity::Error,
                            &unit.path,
                            Span::new(line_no, 1),
                            format!(
                                "불변 변수 수정 불가: '{lhs_var}'는 `mut`로 선언되지 않았습니다."
                            ),
                        )
                        .with_hint(format!("`let mut {lhs_var} = ...;`로 가변 선언하세요."));
                        if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                            d = d.with_snippet(sn);
                        }
                        diags.push(d);
                    }
                    // 활성 대여 중 원본 수정 금지 (NLL)
                    if let Some((ref_name, ref_line)) =
                        find_active_borrow(&locals, &last_use, &lhs_var, line_no)
                    {
                        diags.push(Diagnostic::new(
                            "RS-BORROW-002",
                            RuleCategory::Semantic,
                            Severity::Error,
                            &unit.path,
                            Span::new(line_no, 1),
                            format!(
                                "대여 충돌(Aliasing): '{lhs_var}'가 '{ref_name}'({ref_line}줄)에 의해 대여 중인 동안 수정할 수 없습니다."
                            ),
                        ));
                    }
                }
            }
        }

        // 4) Move 후 재사용(Use-After-Move) 탐지
        let mut checked_on_line: HashSet<String> = HashSet::new();
        for ident in extract_identifiers(line) {
            if !checked_on_line.insert(ident.clone()) {
                continue;
            }
            if let Some(lv) = locals.get(&ident) {
                if let Some(moved_line) = lv.moved_at {
                    if moved_line < line_no {
                        report_use_after_move(unit, &ident, moved_line, line_no, diags);
                    }
                }
            }
        }
        update_scope_depth(line, &mut scope_depth, &mut locals);
    }
}

fn update_scope_depth(line: &str, depth: &mut usize, locals: &mut HashMap<String, LocalVar>) {
    let opens = line.bytes().filter(|&b| b == b'{').count();
    let closes = if line.starts_with('}') {
        0 // 이미 상단에서 처리됨
    } else {
        line.bytes().filter(|&b| b == b'}').count()
    };
    *depth = (*depth + opens).saturating_sub(closes);
    if closes > 0 {
        locals.retain(|_, v| v.scope_depth <= *depth);
    }
}

fn check_borrow_target(
    unit: &ParsedUnit,
    locals: &HashMap<String, LocalVar>,
    last_use: &HashMap<String, usize>,
    target: &str,
    want_mut: bool,
    line_no: usize,
    diags: &mut Vec<Diagnostic>,
) {
    let Some(lv) = locals.get(target) else {
        return;
    };
    if let Some(moved_line) = lv.moved_at {
        report_use_after_move(unit, target, moved_line, line_no, diags);
        return;
    }
    if want_mut && !lv.is_mut {
        diags.push(Diagnostic::new(
            "RS-BORROW-003",
            RuleCategory::Semantic,
            Severity::Error,
            &unit.path,
            Span::new(line_no, 1),
            format!("불변 변수 '{target}'를 가변 참조(&mut {target})로 대여할 수 없습니다."),
        ));
    }

    // NLL 활성 대여 충돌 검사:
    // - 가변 대여 요청 시: 기존 활성 `&` 또는 `&mut` 대여가 하나라도 살아있으면 충돌
    // - 불변 대여 요청 시: 기존 활성 `&mut` 대여가 살아있으면 충돌
    for (ref_name, ref_var) in locals {
        if let Some((ref_target, ref_is_mut, ref_decl_line)) = &ref_var.borrows_from {
            if ref_target != target {
                continue;
            }
            let end_line = last_use.get(ref_name).copied().unwrap_or(*ref_decl_line);
            // NLL: 기존 참조의 마지막 사용이 현재 줄보다 뒤(> line_no)일 때만 아직 살아있음!
            if end_line > line_no && (want_mut || *ref_is_mut) {
                let mut d = Diagnostic::new(
                    "RS-BORROW-002",
                    RuleCategory::Semantic,
                    Severity::Error,
                    &unit.path,
                    Span::new(line_no, 1),
                    format!(
                        "대여 충돌(Aliasing XOR Mutability): '{target}'에 대한 기존 {} 대여 '{}'({}줄, {}줄까지 활성)와 충돌합니다.",
                        if *ref_is_mut { "가변(&mut)" } else { "불변(&)" },
                        ref_name,
                        ref_decl_line,
                        end_line
                    ),
                );
                if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            }
        }
    }
}

fn find_active_borrow(
    locals: &HashMap<String, LocalVar>,
    last_use: &HashMap<String, usize>,
    target: &str,
    line_no: usize,
) -> Option<(String, usize)> {
    for (ref_name, ref_var) in locals {
        if let Some((ref_target, _, decl_line)) = &ref_var.borrows_from {
            if ref_target == target {
                let end_line = last_use.get(ref_name).copied().unwrap_or(*decl_line);
                if end_line > line_no {
                    return Some((ref_name.clone(), *decl_line));
                }
            }
        }
    }
    None
}

fn report_use_after_move(
    unit: &ParsedUnit,
    var_name: &str,
    moved_line: usize,
    use_line: usize,
    diags: &mut Vec<Diagnostic>,
) {
    let mut d = Diagnostic::new(
        "RS-BORROW-001",
        RuleCategory::Semantic,
        Severity::Error,
        &unit.path,
        Span::new(use_line, 1),
        format!(
            "Use-After-Move: 소유권이 {moved_line}번 줄에서 이동된 변수 '{var_name}'를 다시 사용할 수 없습니다."
        ),
    )
    .with_hint("이동 전에 `.clone()`을 호출하거나 참조(`&`)로 대여하세요.");
    if let Some(sn) = extract_line_snippet(&unit.content, use_line) {
        d = d.with_snippet(sn);
    }
    diags.push(d);
}

fn infer_rust_is_copy(decl_part: &str, rhs: &str) -> bool {
    // 명시적 Non-Copy 생성자
    for non_copy in [
        "String::",
        "Vec::",
        "vec![",
        "HashMap::",
        "HashSet::",
        "Box::",
        "PathBuf::",
        "File::",
        ".to_string()",
        ".to_owned()",
        ".into_bytes()",
    ] {
        if rhs.contains(non_copy) {
            return false;
        }
    }
    // 명시적 Copy 원시 타입 주석 또는 리터럴
    for copy_ty in [
        ": i8", ": i16", ": i32", ": i64", ": isize", ": u8", ": u16", ": u32", ": u64",
        ": usize", ": f32", ": f64", ": bool", ": char",
    ] {
        if decl_part.contains(copy_ty) {
            return true;
        }
    }
    if rhs == "true"
        || rhs == "false"
        || rhs.starts_with('\'')
        || rhs.starts_with('"')
        || rhs.trim_end_matches("usize").trim_end_matches("i32").parse::<f64>().is_ok()
    {
        return true;
    }
    true
}

fn is_plain_ident(s: &str) -> bool {
    !s.is_empty()
        && s.chars()
            .enumerate()
            .all(|(i, c)| if i == 0 { c.is_ascii_alphabetic() || c == '_' } else { c.is_ascii_alphanumeric() || c == '_' })
}

fn extract_identifiers(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_q: Option<u8> = None;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = in_q {
            if ch == b'\\' {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_q = Some(b'"');
            i += 1;
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == b'_' {
            let start = i;
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            // 메서드 호출 `.foo`는 로컬 변수가 아니므로 제외
            if start > 0 && bytes[start - 1] == b'.' {
                continue;
            }
            out.push(line[start..i].to_string());
            continue;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::LanguageKind;
    use std::path::PathBuf;

    fn run_rs_borrow(code: &str) -> Vec<Diagnostic> {
        let unit = ParsedUnit {
            path: PathBuf::from("test.rs"),
            rel_path: "test.rs".to_string(),
            lang: LanguageKind::Rust,
            sha256: String::new(),
            content: code.to_string(),
            imports: Vec::new(),
            symbols: Vec::new(),
            syntax_diagnostics: Vec::new(),
            ignore_markers: Vec::new(),
        };
        check_rust_borrow(&unit)
    }

    #[test]
    fn raw_string_fixture_is_not_checked_as_rust_code() {
        let code = r##"
fn test_fixture() {
    let sample = r#"
        let x = 1;
        x = 2;
    "#;
    let _ = sample;
}
"##;
        let diags = run_rs_borrow(code);
        assert!(diags.is_empty(), "Raw 문자열 내부 코드 오탐: {diags:?}");
    }

    #[test]
    fn multiline_method_chain_is_not_treated_as_move() {
        let code = r#"
fn process() {
    let mut comp_h = Vec::new();
    let long_hs: Vec<i32> = comp_h
        .iter()
        .copied()
        .collect();
    let _n = comp_h.len();
    let _m = long_hs.len();
}
"#;
        let diags = run_rs_borrow(code);
        assert!(diags.is_empty(), "멀티라인 메서드 체인을 Move로 오인: {diags:?}");
    }

    #[test]
    fn mut_ref_return_field_reborrow_is_allowed() {
        let code = r#"
fn update(&mut self, id: usize) {
    let exp_mut = self.expert_mut(id);
    let ctc_mut = &mut exp_mut.ctc_head;
    let _ = ctc_mut;
}
"#;
        let diags = run_rs_borrow(code);
        assert!(diags.is_empty(), "가변 참조 반환값의 필드 재대여 오탐: {diags:?}");
    }
}
