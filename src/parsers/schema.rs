//! 3대 시스템 체커 #1: 순수 Rust 내장 JSON / TOML / YAML 스키마 문법 검증기 (외부 serde 없음)

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::{LanguageKind, ParsedUnit};

pub fn parse_schema(path: &Path, rel_path: &str, content: &str, sha256: String) -> ParsedUnit {
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let mut diags = Vec::new();

    match ext.as_str() {
        "json" => {
            // tsconfig.json 등 JSONC 주석이 허용되는 파일은 주석 제거 후 검증
            let is_jsonc = path
                .file_name()
                .map(|s| s.to_string_lossy().to_ascii_lowercase())
                .is_some_and(|n| n.starts_with("tsconfig") || n.ends_with(".jsonc"));
            let cleaned = if is_jsonc {
                strip_jsonc_comments(content)
            } else {
                content.to_string()
            };
            if let Err((span, msg)) = validate_json(&cleaned) {
                let mut d = Diagnostic::new(
                    "SYS001",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    span,
                    format!("JSON 구문 오류: {msg}"),
                );
                if let Some(sn) = extract_line_snippet(content, span.line) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            }
            // package.json 정책: npm 사용 금지(bun 강제) 검사
            if path
                .file_name()
                .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("package.json"))
            {
                for (idx, line) in content.lines().enumerate() {
                    if line.contains("\"npm ") || line.contains("npx ") {
                        diags.push(
                            Diagnostic::new(
                                "HYG010",
                                RuleCategory::Hygiene,
                                Severity::Warning,
                                path,
                                Span::new(idx + 1, 1),
                                "package.json 스크립트에 npm/npx 대신 bun 사용이 권장됩니다.",
                            )
                            .with_hint("npm/npx 호출을 bun / bunx로 교체하세요."),
                        );
                    }
                }
            }
        }
        "toml" => validate_toml(path, content, &mut diags),
        "yaml" | "yml" => validate_yaml(path, content, &mut diags),
        _ => {}
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::Schema,
        sha256,
        content: content.to_string(),
        imports: Vec::new(),
        symbols: Vec::new(),
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}

/// 순수 Rust 재귀 하강 JSON 문법 검증기
struct JsonScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    line: usize,
    col: usize,
}

impl<'a> JsonScanner<'a> {
    fn new(s: &'a str) -> Self {
        let mut sc = Self {
            bytes: s.as_bytes(),
            pos: 0,
            line: 1,
            col: 1,
        };
        // UTF-8 BOM 스킵
        if sc.bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
            sc.pos = 3;
        }
        sc
    }

    fn span(&self) -> Span {
        Span::new(self.line, self.col)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        if b == b'\n' {
            self.line += 1;
            self.col = 1;
        } else {
            self.col += 1;
        }
        Some(b)
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.bump();
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<(), (Span, String)> {
        if depth > 128 {
            return Err((self.span(), "JSON 중첩 깊이가 상한(128)을 초과했습니다.".to_string()));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string(),
            Some(b't') => self.expect_lit(b"true"),
            Some(b'f') => self.expect_lit(b"false"),
            Some(b'n') => self.expect_lit(b"null"),
            Some(b'-' | b'0'..=b'9') => self.parse_number(),
            Some(other) => Err((
                self.span(),
                format!("예상치 못한 문자 '{}'가 나타났습니다.", other as char),
            )),
            None => Err((self.span(), "JSON 값이 비어 있거나 예기치 않게 종료되었습니다.".to_string())),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), (Span, String)> {
        let sp = self.span();
        for &b in lit {
            if self.bump() != Some(b) {
                return Err((sp, format!("유효하지 않은 리터럴입니다 ({} 기대).", String::from_utf8_lossy(lit))));
            }
        }
        Ok(())
    }

    fn parse_string(&mut self) -> Result<(), (Span, String)> {
        let sp = self.span();
        self.bump(); // '"'
        while let Some(b) = self.bump() {
            match b {
                b'"' => return Ok(()),
                b'\\' => {
                    let Some(esc) = self.bump() else {
                        return Err((sp, "문자열 이스케이프가 끝나지 않았습니다.".to_string()));
                    };
                    if esc == b'u' {
                        for _ in 0..4 {
                            if !self.bump().is_some_and(|c| c.is_ascii_hexdigit()) {
                                return Err((self.span(), "유효하지 않은 \\uXXXX 유니코드 이스케이프입니다.".to_string()));
                            }
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err((self.span(), "JSON 문자열 내부에 이스케이프되지 않은 제어 문자가 있습니다.".to_string()));
                }
                _ => {}
            }
        }
        Err((sp, "닫히지 않은 JSON 문자열입니다.".to_string()))
    }

    fn parse_number(&mut self) -> Result<(), (Span, String)> {
        if self.peek() == Some(b'-') {
            self.bump();
        }
        let mut digits = 0;
        while self.peek().is_some_and(|c| c.is_ascii_digit()) {
            self.bump();
            digits += 1;
        }
        if digits == 0 {
            return Err((self.span(), "유효하지 않은 JSON 숫자 형식입니다.".to_string()));
        }
        if self.peek() == Some(b'.') {
            self.bump();
            let mut frac = 0;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
                frac += 1;
            }
            if frac == 0 {
                return Err((self.span(), "소수점 뒤에 숫자가 없습니다.".to_string()));
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.bump();
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.bump();
            }
            let mut exp = 0;
            while self.peek().is_some_and(|c| c.is_ascii_digit()) {
                self.bump();
                exp += 1;
            }
            if exp == 0 {
                return Err((self.span(), "지수 표기 뒤에 숫자가 없습니다.".to_string()));
            }
        }
        Ok(())
    }

    fn parse_object(&mut self, depth: usize) -> Result<(), (Span, String)> {
        self.bump(); // '{'
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.bump();
            return Ok(());
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err((self.span(), "JSON 객체 키는 큰따옴표 문자열이어야 합니다.".to_string()));
            }
            self.parse_string()?;
            self.skip_ws();
            if self.bump() != Some(b':') {
                return Err((self.span(), "JSON 객체 키 뒤에 ':'가 필요합니다.".to_string()));
            }
            self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.skip_ws();
                    if self.peek() == Some(b'}') {
                        return Err((self.span(), "JSON 객체 마지막 항목 뒤에 후행 쉼표(trailing comma)가 있습니다.".to_string()));
                    }
                }
                Some(b'}') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err((self.span(), "JSON 객체에서 ',' 또는 '}'가 필요합니다.".to_string())),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<(), (Span, String)> {
        self.bump(); // '['
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.bump();
            return Ok(());
        }
        loop {
            self.parse_value(depth)?;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.bump();
                    self.skip_ws();
                    if self.peek() == Some(b']') {
                        return Err((self.span(), "JSON 배열 마지막 항목 뒤에 후행 쉼표가 있습니다.".to_string()));
                    }
                }
                Some(b']') => {
                    self.bump();
                    return Ok(());
                }
                _ => return Err((self.span(), "JSON 배열에서 ',' 또는 ']'가 필요합니다.".to_string())),
            }
        }
    }
}

pub fn validate_json(s: &str) -> Result<(), (Span, String)> {
    let mut sc = JsonScanner::new(s);
    sc.parse_value(0)?;
    sc.skip_ws();
    if let Some(ch) = sc.peek() {
        return Err((
            sc.span(),
            format!("JSON 루트 값 뒤에 불필요한 문자 '{}'가 남아 있습니다.", ch as char),
        ));
    }
    Ok(())
}

fn strip_jsonc_comments(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    let mut in_str = false;
    while i < bytes.len() {
        let ch = bytes[i];
        if in_str {
            out.push(ch as char);
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 1;
                out.push(bytes[i] as char);
            } else if ch == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if ch == b'"' {
            in_str = true;
            out.push('"');
            i += 1;
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    out.push('\n');
                }
                i += 1;
            }
            i += 2;
            continue;
        }
        out.push(ch as char);
        i += 1;
    }
    out
}

fn validate_toml(path: &Path, content: &str, diags: &mut Vec<Diagnostic>) {
    let mut bracket_depth: i32 = 0;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if bracket_depth == 0 && line.starts_with('[') {
            if !line.ends_with(']') {
                diags.push(Diagnostic::new(
                    "SYS002",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "TOML 섹션 헤더가 ']'로 닫히지 않았습니다.",
                ));
            }
            continue;
        }
        for b in line.bytes() {
            if b == b'[' {
                bracket_depth += 1;
            } else if b == b']' {
                bracket_depth -= 1;
            }
        }
        if bracket_depth == 0 && !line.contains('=') && !line.starts_with('"') && !line.starts_with('\'') && !line.ends_with(',') && line != "]" && line != "}" {
            diags.push(Diagnostic::new(
                "SYS002",
                RuleCategory::System,
                Severity::Error,
                path,
                Span::new(line_no, 1),
                format!("TOML 키-값 구문('=' 누락)이 올바르지 않습니다: {line}"),
            ));
        }
    }
    if bracket_depth != 0 {
        diags.push(Diagnostic::new(
            "SYS002",
            RuleCategory::System,
            Severity::Error,
            path,
            Span::new(1, 1),
            "TOML 배열 대괄호('[', ']')의 짝이 맞지 않습니다.",
        ));
    }
}

fn validate_yaml(path: &Path, content: &str, diags: &mut Vec<Diagnostic>) {
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line.starts_with('\t') {
            diags.push(Diagnostic::new(
                "SYS003",
                RuleCategory::System,
                Severity::Error,
                path,
                Span::new(line_no, 1),
                "YAML 들여쓰기에 탭(\\t) 문자를 사용할 수 없습니다.",
            ));
        }
    }
}
