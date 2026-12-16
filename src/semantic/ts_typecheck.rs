//! Tier 3A: TypeScript / Svelte 5 심층 타입 추론기
//! - 양방향 타입 추론 (원시·리터럴·유니온·제네릭·객체·배열)
//! - `const` 재할당 금지, 명시적 타입 주석 ↔ 대입값 타입 불일치, 제네릭 타입 인자 대조
//! - `node_modules` `.d.ts` 인덱스 기반 외부 패키지 named import 실존 검증
//! - 함수 호출 인자 수 및 타입 불일치 검증

use std::collections::HashMap;

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::clike::{extract_quoted_after, strip_inline_comment, take_ident};
use crate::parsers::{LanguageKind, ParsedUnit};
use crate::pool;
use crate::semantic::ts_dts_index::DtsSymbolIndex;

/// TypeScript 핵심 타입 표현
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TsType {
    String,
    Number,
    Boolean,
    Null,
    Undefined,
    Void,
    Array(Box<TsType>),
    Union(Vec<TsType>),
    Generic(String, Vec<TsType>),
    Named(String),
    Any,
    Unknown,
}

impl TsType {
    pub fn parse(raw: &str) -> Self {
        Self::parse_depth(raw, 0)
    }

    fn parse_depth(raw: &str, depth: usize) -> Self {
        let s = raw.trim().trim_end_matches(';').trim();
        if s.is_empty() || depth > 8 {
            return TsType::Unknown;
        }
        // 유니온 분해 (`A | B`)
        if let Some(parts) = split_top_level(s, '|') {
            if parts.len() > 1 {
                return TsType::Union(parts.into_iter().map(|p| TsType::parse_depth(&p, depth + 1)).collect());
            }
        }
        if let Some(inner) = s.strip_suffix("[]") {
            return TsType::Array(Box::new(TsType::parse_depth(inner, depth + 1)));
        }
        if let Some(lt) = s.find('<') {
            if lt > 0 && s.ends_with('>') {
                let base = s[..lt].trim().to_string();
                let args_str = &s[lt + 1..s.len() - 1];
                let args: Vec<TsType> = split_top_level(args_str, ',')
                    .unwrap_or_else(|| vec![args_str.to_string()])
                    .into_iter()
                    .map(|a| TsType::parse_depth(&a, depth + 1))
                    .collect();
                if base == "Array" || base == "readonly Array" {
                    if let Some(first) = args.first() {
                        return TsType::Array(Box::new(first.clone()));
                    }
                }
                return TsType::Generic(base, args);
            }
        }
        match s {
            "string" => TsType::String,
            "number" => TsType::Number,
            "boolean" => TsType::Boolean,
            "null" => TsType::Null,
            "undefined" => TsType::Undefined,
            "void" => TsType::Void,
            "any" => TsType::Any,
            "unknown" => TsType::Unknown,
            other if (other.starts_with('"') && other.ends_with('"')) || (other.starts_with('\'') && other.ends_with('\'')) => {
                TsType::String
            }
            other if other == "true" || other == "false" => TsType::Boolean,
            other if other.parse::<f64>().is_ok() => TsType::Number,
            other => TsType::Named(other.to_string()),
        }
    }

    /// `source`가 `target`에 할당 가능한지 구조적 호환성 판정
    pub fn is_assignable_to(&self, target: &TsType) -> bool {
        if matches!(self, TsType::Any | TsType::Unknown)
            || matches!(target, TsType::Any | TsType::Unknown)
        {
            return true;
        }
        if self == target {
            return true;
        }
        if let TsType::Union(members) = target {
            return members.iter().any(|m| self.is_assignable_to(m));
        }
        if let TsType::Union(members) = self {
            return members.iter().all(|m| m.is_assignable_to(target));
        }
        match (self, target) {
            (TsType::Array(a), TsType::Array(b)) => a.is_assignable_to(b),
            (TsType::Generic(n1, a1), TsType::Generic(n2, a2)) => {
                n1 == n2
                    && a1.len() == a2.len()
                    && a1.iter().zip(a2.iter()).all(|(x, y)| x.is_assignable_to(y))
            }
            // Named 사용자 정의 타입은 오탐 방지를 위해 보수적으로 허용
            (TsType::Named(_), _) | (_, TsType::Named(_)) => true,
            _ => false,
        }
    }

    pub fn display_name(&self) -> String {
        match self {
            TsType::String => "string".to_string(),
            TsType::Number => "number".to_string(),
            TsType::Boolean => "boolean".to_string(),
            TsType::Null => "null".to_string(),
            TsType::Undefined => "undefined".to_string(),
            TsType::Void => "void".to_string(),
            TsType::Array(inner) => format!("{}[]", inner.display_name()),
            TsType::Union(ms) => ms
                .iter()
                .map(|m| m.display_name())
                .collect::<Vec<_>>()
                .join(" | "),
            TsType::Generic(n, args) => format!(
                "{}<{}>",
                n,
                args.iter()
                    .map(|a| a.display_name())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            TsType::Named(n) => n.clone(),
            TsType::Any => "any".to_string(),
            TsType::Unknown => "unknown".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
struct VarBinding {
    ty: TsType,
    is_const: bool,
}

/// 중괄호 블록(`{ ... }`) 기반 렉시컬 스코프 스택
/// - 함수/블록 종료(`}`) 시 지역 변수(`const`/`let`)를 자동 해제해 타 스코프 오염 차단
/// - 안쪽 스코프 선언이 바깥 스코프 변수를 자연스럽게 섀도잉
#[derive(Debug)]
struct ScopeStack {
    frames: Vec<HashMap<String, VarBinding>>,
}

impl ScopeStack {
    fn new() -> Self {
        Self {
            frames: vec![HashMap::new()],
        }
    }

    fn enter_block(&mut self) {
        self.frames.push(HashMap::new());
    }

    fn exit_block(&mut self) {
        if self.frames.len() > 1 {
            self.frames.pop();
        }
    }

    fn define(&mut self, name: String, binding: VarBinding) {
        if let Some(top) = self.frames.last_mut() {
            top.insert(name, binding);
        }
    }

    fn lookup(&self, name: &str) -> Option<&VarBinding> {
        for frame in self.frames.iter().rev() {
            if let Some(b) = frame.get(name) {
                return Some(b);
            }
        }
        None
    }

    fn depth(&self) -> usize {
        self.frames.len().saturating_sub(1)
    }
}

/// 줄 단위 주석·문자열·템플릿 리터럴을 인식하는 경량 렉서 상태
#[derive(Debug, Default)]
struct BraceLexState {
    in_block_comment: bool,
    in_template: bool,
    template_expr_depth: usize,
}

#[derive(Debug, Default)]
struct LineBraceDelta {
    /// 줄 시작 시점의 선행 `}` 개수 (구문 검사 전에 먼저 블록 탈출)
    leading_closes: usize,
    /// 줄 내부의 순증가 `{` 개수
    opens_after: usize,
    /// 줄 내부의 순감소 `}` 개수
    closes_after: usize,
    /// 이 줄 시작 시점이 블록 주석 또는 템플릿 문자열 본문 내부인지 여부
    started_in_non_code: bool,
}

impl BraceLexState {
    fn scan_line(&mut self, raw_line: &str) -> LineBraceDelta {
        let mut delta = LineBraceDelta {
            started_in_non_code: self.in_block_comment || (self.in_template && self.template_expr_depth == 0),
            ..Default::default()
        };

        let bytes = raw_line.as_bytes();
        let mut i = 0usize;
        let mut seen_code_token = false;
        let mut in_quote: Option<u8> = None;

        while i < bytes.len() {
            let b = bytes[i];

            if self.in_block_comment {
                if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                    self.in_block_comment = false;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            if let Some(q) = in_quote {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == q {
                    in_quote = None;
                }
                i += 1;
                continue;
            }

            if self.in_template && self.template_expr_depth == 0 {
                if b == b'\\' {
                    i += 2;
                    continue;
                }
                if b == b'`' {
                    self.in_template = false;
                    i += 1;
                    continue;
                }
                if b == b'$' && i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    self.template_expr_depth = 1;
                    i += 2;
                    continue;
                }
                i += 1;
                continue;
            }

            // 라인 주석
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            // 블록 주석 시작
            if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
                self.in_block_comment = true;
                i += 2;
                continue;
            }

            match b {
                b' ' | b'\t' | b'\r' => {}
                b'"' | b'\'' => {
                    seen_code_token = true;
                    in_quote = Some(b);
                }
                b'`' => {
                    seen_code_token = true;
                    self.in_template = true;
                }
                b'{' => {
                    seen_code_token = true;
                    if self.in_template && self.template_expr_depth > 0 {
                        self.template_expr_depth += 1;
                    } else {
                        delta.opens_after += 1;
                    }
                }
                b'}' => {
                    if self.in_template && self.template_expr_depth > 0 {
                        self.template_expr_depth -= 1;
                    } else if !seen_code_token {
                        delta.leading_closes += 1;
                    } else if delta.opens_after > 0 {
                        delta.opens_after -= 1;
                    } else {
                        delta.closes_after += 1;
                    }
                }
                _ => {
                    seen_code_token = true;
                }
            }
            i += 1;
        }

        delta
    }
}

#[derive(Debug, Clone)]
struct FnSig {
    param_names: Vec<String>,
    param_types: Vec<TsType>,
    required_params: usize,
    is_variadic: bool,
}

/// 프로젝트 전체 TS/JS/Svelte 파일에 대한 심층 타입 추론 및 `.d.ts` 심볼 검증 (멀티스레드 병렬)
pub fn check_ts_project(
    units: &[ParsedUnit],
    dts_index: &DtsSymbolIndex,
    threads: usize,
) -> Vec<Diagnostic> {
    let ts_units: Vec<&ParsedUnit> = units
        .iter()
        .filter(|u| {
            matches!(
                u.lang,
                LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte
            )
        })
        .collect();
    pool::parallel_map(&ts_units, threads, |u| {
        let mut local = Vec::new();
        check_single_ts_unit(u, dts_index, &mut local);
        local
    })
    .into_iter()
    .flatten()
    .collect()
}

fn check_single_ts_unit(
    unit: &ParsedUnit,
    dts_index: &DtsSymbolIndex,
    diags: &mut Vec<Diagnostic>,
) {
    let mut scopes = ScopeStack::new();
    let mut funcs: HashMap<String, FnSig> = HashMap::new();
    let mut lex_state = BraceLexState::default();
    let mut pending_fn_params: Vec<(String, TsType)> = Vec::new();

    for (idx, raw_line) in unit.content.lines().enumerate() {
        let line_no = idx + 1;
        let brace_delta = lex_state.scan_line(raw_line);

        // 줄 시작 선행 `}`를 먼저 반영해 이전 블록 스코프의 지역 변수를 즉시 해제
        for _ in 0..brace_delta.leading_closes {
            scopes.exit_block();
        }

        let line = strip_inline_comment(raw_line).trim();
        let skip_statement = brace_delta.started_in_non_code || line.is_empty();

        if !skip_statement {
            // 1) `.d.ts` 인덱스 기반 외부 패키지 named import 검증 (`import { Foo } from "pkg"`)
            if line.starts_with("import ") && line.contains('{') && line.contains(" from ") {
                if let Some(pkg) = extract_quoted_after(line, " from ") {
                    if !pkg.starts_with('.') && !pkg.starts_with("node:") && pkg != "bun" && !pkg.starts_with("bun:") {
                        let pkg_root = normalize_pkg_name(&pkg);
                        if dts_index.has_package(&pkg_root) {
                            if let (Some(o), Some(c)) = (line.find('{'), line.find('}')) {
                                if o < c {
                                    for item in line[o + 1..c].split(',') {
                                        let clean = item
                                            .trim()
                                            .strip_prefix("type ")
                                            .unwrap_or(item.trim())
                                            .split(" as ")
                                            .next()
                                            .unwrap_or("")
                                            .trim();
                                        if !clean.is_empty() && !dts_index.has_export(&pkg_root, clean) {
                                            diags.push(Diagnostic::new(
                                                "TS-DTS-001",
                                                RuleCategory::Semantic,
                                                Severity::Warning,
                                                &unit.path,
                                                Span::new(line_no, 1),
                                                format!(
                                                    "외부 패키지 '{pkg_root}'의 .d.ts 인덱스에서 export 심볼 '{clean}'을 찾을 수 없습니다."
                                                ),
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 2) 함수 시그니처 수집 (`function foo(a: number, b?: string): boolean`)
            let fn_body = line
                .strip_prefix("export ")
                .unwrap_or(line)
                .strip_prefix("async ")
                .unwrap_or_else(|| line.strip_prefix("export ").unwrap_or(line));
            if let Some(rest) = fn_body.strip_prefix("function ") {
                if let Some(name) = take_ident(rest) {
                    if let (Some(lp), Some(rp)) = (rest.find('('), rest.find(')')) {
                        if lp < rp {
                            let params_str = &rest[lp + 1..rp];
                            let sig = parse_fn_params(params_str);
                            pending_fn_params = sig
                                .param_names
                                .iter()
                                .cloned()
                                .zip(sig.param_types.iter().cloned())
                                .collect();
                            funcs.insert(name, sig);
                        }
                    }
                }
            }

            // 3) 변수 선언 & 명시적 타입 주석 ↔ 초기화 값 타입 검증 (`const x: number = "abc"`, `let db: Database;`)
            let decl_line = line.strip_prefix("export ").unwrap_or(line);
            if let Some((is_const, decl_rest)) = decl_line
                .strip_prefix("const ")
                .map(|r| (true, r))
                .or_else(|| decl_line.strip_prefix("let ").map(|r| (false, r)))
            {
                if !decl_rest.starts_with('{') && !decl_rest.starts_with('[') {
                    if let Some(name) = take_ident(decl_rest) {
                        let after_name = decl_rest[name.len()..].trim();
                        if let Some(after_colon) = after_name.strip_prefix(':') {
                            if let Some((ty_part, expr_part)) = split_top_level_eq(after_colon) {
                                let declared = TsType::parse(ty_part);
                                let inferred = infer_expr_type(expr_part, &scopes);
                                if !inferred.is_assignable_to(&declared) {
                                    let mut d = Diagnostic::new(
                                        "TS-TYPE-001",
                                        RuleCategory::Semantic,
                                        Severity::Error,
                                        &unit.path,
                                        Span::new(line_no, 1),
                                        format!(
                                            "타입 불일치: '{}' 타입은 '{}' 타입 변수 '{}'에 할당할 수 없습니다.",
                                            inferred.display_name(),
                                            declared.display_name(),
                                            name
                                        ),
                                    );
                                    if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                                        d = d.with_snippet(sn);
                                    }
                                    diags.push(d);
                                }
                                scopes.define(
                                    name,
                                    VarBinding {
                                        ty: declared,
                                        is_const,
                                    },
                                );
                            } else {
                                // 초기화 식이 없는 타입 선언 (`let db: Database;`)도 현재 스코프에 정확히 등록
                                let declared = TsType::parse(after_colon);
                                scopes.define(
                                    name,
                                    VarBinding {
                                        ty: declared,
                                        is_const,
                                    },
                                );
                            }
                        } else if let Some(after_eq) = after_name.strip_prefix('=') {
                            let inferred = infer_expr_type(after_eq, &scopes);
                            scopes.define(
                                name,
                                VarBinding {
                                    ty: inferred,
                                    is_const,
                                },
                            );
                        } else if !is_const {
                            // `let x;` 형태 선언도 현재 스코프에 가변 바인딩으로 등록
                            scopes.define(
                                name,
                                VarBinding {
                                    ty: TsType::Unknown,
                                    is_const: false,
                                },
                            );
                        }
                    }
                }
            } else if scopes.depth() <= 6 {
                // 4) 기존 변수 재할당 검사 (`const` 재할당 및 타입 불일치) — 현재 렉시컬 스코프 체인 기준
                if let Some(name) = take_ident(line) {
                    let after = line[name.len()..].trim();
                    if let Some(expr) = after.strip_prefix('=') {
                        if !expr.starts_with('=') && !expr.starts_with('>') {
                            if let Some(binding) = scopes.lookup(&name).cloned() {
                                if binding.is_const {
                                    let mut d = Diagnostic::new(
                                        "TS-TYPE-002",
                                        RuleCategory::Semantic,
                                        Severity::Error,
                                        &unit.path,
                                        Span::new(line_no, 1),
                                        format!("상수(const) 변수 '{name}'에 값을 재할당할 수 없습니다."),
                                    );
                                    if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                                        d = d.with_snippet(sn);
                                    }
                                    diags.push(d);
                                } else {
                                    let rhs_ty = infer_expr_type(expr, &scopes);
                                    if !rhs_ty.is_assignable_to(&binding.ty) {
                                        diags.push(Diagnostic::new(
                                            "TS-TYPE-001",
                                            RuleCategory::Semantic,
                                            Severity::Error,
                                            &unit.path,
                                            Span::new(line_no, 1),
                                            format!(
                                                "타입 불일치: '{}' 타입을 '{}' 타입 변수 '{}'에 재할당할 수 없습니다.",
                                                rhs_ty.display_name(),
                                                binding.ty.display_name(),
                                                name
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }

            // 5) 로컬 정의 함수 호출 시 인자 개수 & 타입 검증 — O(1) 해시 조회 (기존 O(Lines × Funcs) 제거)
            if !funcs.is_empty()
                && line.contains('(')
                && !line.starts_with("function ")
                && !line.starts_with("export function ")
                && !line.starts_with("async function ")
                && !line.starts_with("export async function ")
            {
                let bytes = line.as_bytes();
                let mut scan = 0usize;
                while scan < bytes.len() {
                    let Some(rel_lp) = line[scan..].find('(') else {
                        break;
                    };
                    let lp = scan + rel_lp;
                    scan = lp + 1;
                    if lp == 0 {
                        continue;
                    }
                    // `(` 직전의 식별자 경계 역탐색
                    let mut id_start = lp;
                    while id_start > 0 {
                        let b = bytes[id_start - 1];
                        if b.is_ascii_alphanumeric() || b == b'_' || b == b'$' {
                            id_start -= 1;
                        } else {
                            break;
                        }
                    }
                    if id_start == lp {
                        continue;
                    }
                    // 메서드 호출 `.foo(` 제외
                    if id_start > 0 && bytes[id_start - 1] == b'.' {
                        continue;
                    }
                    let fname = &line[id_start..lp];
                    let Some(sig) = funcs.get(fname) else {
                        continue;
                    };
                    // `function foo(` 선언 자체 제외
                    if line[..id_start].trim_end().ends_with("function") {
                        continue;
                    }
                    let rest = &line[lp + 1..];
                    if let Some(rp) = find_matching_paren(rest) {
                        let args_str = rest[..rp].trim();
                        let args: Vec<String> = if args_str.is_empty() {
                            Vec::new()
                        } else {
                            split_top_level(args_str, ',').unwrap_or_else(|| vec![args_str.to_string()])
                        };
                        if args.len() < sig.required_params
                            || (!sig.is_variadic && args.len() > sig.param_types.len())
                        {
                            diags.push(Diagnostic::new(
                                "TS-TYPE-003",
                                RuleCategory::Semantic,
                                Severity::Error,
                                &unit.path,
                                Span::new(line_no, id_start + 1),
                                format!(
                                    "함수 '{fname}' 인자 개수 불일치: {}-{}개 필요하지만 {}개가 전달되었습니다.",
                                    sig.required_params,
                                    sig.param_types.len(),
                                    args.len()
                                ),
                            ));
                        } else {
                            for (ai, arg_expr) in args.iter().enumerate() {
                                if let Some(expected_ty) = sig.param_types.get(ai) {
                                    let actual_ty = infer_expr_type(arg_expr, &scopes);
                                    if !actual_ty.is_assignable_to(expected_ty) {
                                        diags.push(Diagnostic::new(
                                            "TS-TYPE-004",
                                            RuleCategory::Semantic,
                                            Severity::Error,
                                            &unit.path,
                                            Span::new(line_no, id_start + 1),
                                            format!(
                                                "함수 '{fname}' {}번째 인자 타입 불일치: '{}' 기대, '{}' 전달됨.",
                                                ai + 1,
                                                expected_ty.display_name(),
                                                actual_ty.display_name()
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // 줄 내부의 순 블록 진입/탈출 반영 (함수 본문 진입 시 파라미터를 지역 가변 바인딩으로 등록)
        for o in 0..brace_delta.opens_after {
            scopes.enter_block();
            if o == 0 && !pending_fn_params.is_empty() {
                for (pname, pty) in pending_fn_params.drain(..) {
                    scopes.define(
                        pname,
                        VarBinding {
                            ty: pty,
                            is_const: false,
                        },
                    );
                }
            }
        }
        for _ in 0..brace_delta.closes_after {
            scopes.exit_block();
        }
    }

    // 6) Svelte 5 Runes: `$state` / `$derived` 기본 구문 및 미정의 식별자 힌트
    if unit.lang == LanguageKind::Svelte && unit.content.contains("export let ") && unit.content.contains("$state(") {
        diags.push(Diagnostic::new(
            "TS-SVELTE-001",
            RuleCategory::Semantic,
            Severity::Warning,
            &unit.path,
            Span::new(1, 1),
            "Svelte 5 Runes($state)와 레거시 `export let`이 혼용되어 있습니다. `$props()` 사용을 권장합니다.",
        ));
    }
}

fn infer_expr_type(raw_expr: &str, scopes: &ScopeStack) -> TsType {
    let e = raw_expr.trim().trim_end_matches(';').trim();
    if e.is_empty() {
        return TsType::Unknown;
    }
    if (e.starts_with('"') && e.ends_with('"'))
        || (e.starts_with('\'') && e.ends_with('\''))
        || (e.starts_with('`') && e.ends_with('`'))
    {
        return TsType::String;
    }
    if e == "true" || e == "false" {
        return TsType::Boolean;
    }
    if e == "null" {
        return TsType::Null;
    }
    if e == "undefined" {
        return TsType::Undefined;
    }
    if e.parse::<f64>().is_ok() {
        return TsType::Number;
    }
    if e.starts_with('[') && e.ends_with(']') {
        let inner = e[1..e.len() - 1].trim();
        if inner.is_empty() {
            return TsType::Array(Box::new(TsType::Unknown));
        }
        let first = split_top_level(inner, ',')
            .and_then(|v| v.into_iter().next())
            .unwrap_or_else(|| inner.to_string());
        return TsType::Array(Box::new(infer_expr_type(&first, scopes)));
    }
    // Svelte 5 `$state<T>(init)` 제네릭 추론
    if let Some(rest) = e.strip_prefix("$state<") {
        if let Some(gt) = rest.find('>') {
            return TsType::parse(&rest[..gt]);
        }
    }
    if let Some(rest) = e.strip_prefix("$state(") {
        if let Some(rp) = find_matching_paren(rest) {
            return infer_expr_type(&rest[..rp], scopes);
        }
    }
    if let Some(b) = scopes.lookup(e) {
        return b.ty.clone();
    }
    TsType::Unknown
}

fn parse_fn_params(params_str: &str) -> FnSig {
    if params_str.trim().is_empty() {
        return FnSig {
            param_names: Vec::new(),
            param_types: Vec::new(),
            required_params: 0,
            is_variadic: false,
        };
    }
    let parts = split_top_level(params_str, ',').unwrap_or_else(|| vec![params_str.to_string()]);
    let mut param_names = Vec::new();
    let mut param_types = Vec::new();
    let mut required_params = 0;
    let mut is_variadic = false;
    for part in parts {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        if let Some(rest) = p.strip_prefix("...") {
            is_variadic = true;
            param_names.push(take_ident(rest).unwrap_or_default());
            param_types.push(TsType::Unknown);
            continue;
        }
        let is_opt = p.contains("?:") || p.contains('=');
        if !is_opt {
            required_params += 1;
        }
        param_names.push(take_ident(p).unwrap_or_default());
        let ty = p
            .split_once(':')
            .map(|(_, rhs)| {
                let before_eq = rhs.split('=').next().unwrap_or(rhs);
                TsType::parse(before_eq)
            })
            .unwrap_or(TsType::Unknown);
        param_types.push(ty);
    }
    FnSig {
        param_names,
        param_types,
        required_params,
        is_variadic,
    }
}

fn normalize_pkg_name(spec: &str) -> String {
    if spec.starts_with('@') {
        let parts: Vec<&str> = spec.split('/').take(2).collect();
        parts.join("/")
    } else {
        spec.split('/').next().unwrap_or(spec).to_string()
    }
}

fn split_top_level_eq(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut depth = 0i32;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'<' | b'(' | b'[' | b'{' => depth += 1,
            b'>' | b')' | b']' | b'}' => depth = (depth - 1).max(0),
            b'=' if depth == 0 => {
                if i + 1 < bytes.len() && (bytes[i + 1] == b'=' || bytes[i + 1] == b'>') {
                    i += 2;
                    continue;
                }
                return Some((s[..i].trim(), s[i + 1..].trim()));
            }
            _ => {}
        }
        i += 1;
    }
    None
}

fn split_top_level(s: &str, sep: char) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    let mut in_q: Option<char> = None;
    let mut start = 0usize;
    for (i, ch) in s.char_indices() {
        if let Some(q) = in_q {
            if ch == q {
                in_q = None;
            }
            continue;
        }
        match ch {
            '"' | '\'' | '`' => in_q = Some(ch),
            '<' | '(' | '[' | '{' => depth += 1,
            '>' | ')' | ']' | '}' => depth = (depth - 1).max(0),
            c if c == sep && depth == 0 => {
                out.push(s[start..i].trim().to_string());
                start = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(s[start..].trim().to_string());
    Some(out)
}

fn find_matching_paren(s: &str) -> Option<usize> {
    let mut depth = 1i32;
    let mut in_q: Option<u8> = None;
    let bytes = s.as_bytes();
    let mut i = 0;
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
        } else {
            match ch {
                b'"' | b'\'' | b'`' => in_q = Some(ch),
                b'(' => depth += 1,
                b')' => {
                    depth -= 1;
                    if depth == 0 {
                        return Some(i);
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn run_ts_check(code: &str) -> Vec<Diagnostic> {
        let unit = ParsedUnit {
            path: PathBuf::from("test.ts"),
            rel_path: "test.ts".to_string(),
            lang: LanguageKind::TypeScript,
            sha256: String::new(),
            content: code.to_string(),
            imports: Vec::new(),
            symbols: Vec::new(),
            syntax_diagnostics: Vec::new(),
            ignore_markers: Vec::new(),
        };
        let dts = DtsSymbolIndex::default();
        check_ts_project(&[unit], &dts, 1)
    }

    #[test]
    fn fn_local_const_does_not_leak_to_outer_let() {
        let code = r#"
function createTestDb() {
  const db = new Database(":memory:");
  db.run(`CREATE TABLE t (id INT);`);
  return db;
}

describe("suite", () => {
  let db: Database;
  beforeEach(() => {
    db = createTestDb();
  });
});
"#;
        let diags = run_ts_check(code);
        assert!(
            !diags.iter().any(|d| d.rule_id == "TS-TYPE-002"),
            "함수 지역 const가 외부 let에 누출되어 오탐 발생: {diags:?}"
        );
    }

    #[test]
    fn inner_let_shadows_outer_const_and_outer_reassign_still_errors() {
        let code = r#"
const x = 1;
{
  let x = 2;
  x = 3;
}
x = 4;
"#;
        let diags = run_ts_check(code);
        let const_errs: Vec<&Diagnostic> = diags.iter().filter(|d| d.rule_id == "TS-TYPE-002").collect();
        assert_eq!(const_errs.len(), 1, "외부 const 재할당 1건만 정확히 검출해야 함: {diags:?}");
        assert_eq!(const_errs[0].span.line, 7);
    }

    #[test]
    fn template_literal_braces_do_not_corrupt_scope() {
        let code = r#"
function render(name: string) {
  const msg = `hello { ${name} } world {`;
  return msg;
}
let msg: string;
msg = "ok";
"#;
        let diags = run_ts_check(code);
        assert!(
            !diags.iter().any(|d| d.rule_id == "TS-TYPE-002"),
            "템플릿 리터럴 중괄호로 스코프가 틀어지면 안 됨: {diags:?}"
        );
    }

    #[test]
    fn function_param_shadows_outer_const() {
        let code = r#"
const count = 10;
function bump(count: number) {
  count = 20;
  return count;
}
"#;
        let diags = run_ts_check(code);
        assert!(
            !diags.iter().any(|d| d.rule_id == "TS-TYPE-002"),
            "함수 파라미터가 외부 const를 섀도잉해야 함: {diags:?}"
        );
    }
}
