//! 11대 언어·시스템 체커 + `.syn` 공통 AST/심볼 모델 및 파서 디스패처

pub mod clike;
pub mod native_bin;
pub mod nsis;
pub mod python;
pub mod schema;
pub mod svelte;
pub mod syn;

use std::path::{Path, PathBuf};

use crate::diagnostic::{Diagnostic, Span};

/// 기존 `synapse-compiler`와 100% 동일한 11대 체커 + `.syn` 언어 열거형
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LanguageKind {
    // 8대 표준 언어
    Rust,
    Svelte,
    TypeScript,
    JavaScript,
    Java,
    Cpp,
    CSharp,
    Go,
    Python,
    // 3대 시스템 무결성 + 시냅스 제어 언어
    Schema,
    NativeBinary,
    Nsis,
    Syn,
}

impl LanguageKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            LanguageKind::Rust => "rust",
            LanguageKind::Svelte => "svelte",
            LanguageKind::TypeScript => "typescript",
            LanguageKind::JavaScript => "javascript",
            LanguageKind::Java => "java",
            LanguageKind::Cpp => "cpp",
            LanguageKind::CSharp => "csharp",
            LanguageKind::Go => "go",
            LanguageKind::Python => "python",
            LanguageKind::Schema => "schema",
            LanguageKind::NativeBinary => "native",
            LanguageKind::Nsis => "nsis",
            LanguageKind::Syn => "syn",
        }
    }

    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_string_lossy().to_ascii_lowercase();
        match ext.as_str() {
            "rs" => Some(LanguageKind::Rust),
            "svelte" => Some(LanguageKind::Svelte),
            "ts" | "tsx" | "mts" | "cts" => Some(LanguageKind::TypeScript),
            "js" | "jsx" | "mjs" | "cjs" => Some(LanguageKind::JavaScript),
            "java" => Some(LanguageKind::Java),
            "c" | "cc" | "cpp" | "cxx" | "h" | "hh" | "hpp" | "hxx" => Some(LanguageKind::Cpp),
            "cs" => Some(LanguageKind::CSharp),
            "go" => Some(LanguageKind::Go),
            "py" => Some(LanguageKind::Python),
            "json" | "toml" | "yaml" | "yml" => Some(LanguageKind::Schema),
            "dll" | "so" | "dylib" => Some(LanguageKind::NativeBinary),
            "nsi" | "nsh" => Some(LanguageKind::Nsis),
            "syn" => Some(LanguageKind::Syn),
            _ => None,
        }
    }

    pub fn matches_filter(&self, filter: &str) -> bool {
        let f = filter.trim().to_ascii_lowercase();
        match f.as_str() {
            "rs" | "rust" => *self == LanguageKind::Rust,
            "svelte" | "svelte5" => *self == LanguageKind::Svelte,
            "ts" | "tsx" | "typescript" => *self == LanguageKind::TypeScript,
            "js" | "jsx" | "javascript" => *self == LanguageKind::JavaScript,
            "java" => *self == LanguageKind::Java,
            "c" | "cpp" | "c++" => *self == LanguageKind::Cpp,
            "cs" | "csharp" | "c#" => *self == LanguageKind::CSharp,
            "go" | "golang" => *self == LanguageKind::Go,
            "py" | "python" => *self == LanguageKind::Python,
            "schema" | "json" | "toml" | "yaml" => *self == LanguageKind::Schema,
            "native" | "bin" | "binary" | "dll" => *self == LanguageKind::NativeBinary,
            "nsis" | "nsi" => *self == LanguageKind::Nsis,
            "syn" | "synapse" => *self == LanguageKind::Syn,
            _ => self.as_str() == f,
        }
    }
}

/// 추출된 Import / Include / File 참조
#[derive(Debug, Clone)]
pub struct ImportRef {
    pub specifier: String,
    pub span: Span,
    pub is_relative: bool,
}

/// 크로스-언어 계약(Tauri IPC / Bun FFI) 및 심층 심볼 테이블용 선언
#[derive(Debug, Clone)]
pub struct SymbolDecl {
    pub name: String,
    pub kind: SymbolKind,
    pub signature: String,
    pub span: Span,
    pub is_exported: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    TypeOrStruct,
    TraitOrInterface,
    TauriCommand,
    ExternCFn,
    TauriInvokeCall,
    FfiSymbolRef,
}

/// 파싱 완료된 단일 파일 단위 (Tier 1 + Tier 2/3 공용 입력)
#[derive(Debug, Clone)]
pub struct ParsedUnit {
    pub path: PathBuf,
    pub rel_path: String,
    pub lang: LanguageKind,
    pub sha256: String,
    pub content: String,
    pub imports: Vec<ImportRef>,
    pub symbols: Vec<SymbolDecl>,
    pub syntax_diagnostics: Vec<Diagnostic>,
    pub ignore_markers: Vec<(usize, String)>, // (줄번호, 억제된 규칙 또는 ALL)
}

/// 소스 내 `// synapse-ignore` 또는 `# synapse-ignore` 마커를 추출 (자기 개선 오탐 학습에도 활용)
pub fn extract_ignore_markers(content: &str) -> Vec<(usize, String)> {
    let mut markers = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        if let Some(pos) = line.find("synapse-ignore") {
            let rest = line[pos + "synapse-ignore".len()..].trim();
            let rule = rest
                .trim_start_matches(':')
                .split_whitespace()
                .next()
                .unwrap_or("ALL")
                .to_string();
            markers.push((idx + 1, rule));
        }
    }
    markers
}

/// UTF-8 BOM 및 UTF-16 LE/BE BOM 소스 파일을 안전하게 UTF-8 문자열로 디코딩
pub fn decode_source_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(&bytes[3..]).into_owned();
    }
    if bytes.starts_with(&[0xFF, 0xFE]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 2 {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect();
        return String::from_utf16_lossy(&units);
    }
    String::from_utf8_lossy(bytes).into_owned()
}

/// 파일 언어에 맞는 내장 무의존성 파서로 디스패치
pub fn parse_file(
    path: &Path,
    rel_path: &str,
    lang: LanguageKind,
    bytes: &[u8],
    sha256: String,
) -> ParsedUnit {
    if lang == LanguageKind::NativeBinary {
        return native_bin::parse_native_binary(path, rel_path, bytes, sha256);
    }

    let content = decode_source_bytes(bytes);
    let ignore_markers = extract_ignore_markers(&content);

    let mut unit = match lang {
        LanguageKind::Rust
        | LanguageKind::TypeScript
        | LanguageKind::JavaScript
        | LanguageKind::Java
        | LanguageKind::Cpp
        | LanguageKind::CSharp
        | LanguageKind::Go => clike::parse_clike(path, rel_path, lang, &content, sha256),
        LanguageKind::Svelte => svelte::parse_svelte(path, rel_path, &content, sha256),
        LanguageKind::Python => python::parse_python(path, rel_path, &content, sha256),
        LanguageKind::Schema => schema::parse_schema(path, rel_path, &content, sha256),
        LanguageKind::Nsis => nsis::parse_nsis(path, rel_path, &content, sha256),
        LanguageKind::Syn => syn::parse_syn(path, rel_path, &content, sha256),
        LanguageKind::NativeBinary => unreachable!(),
    };
    unit.ignore_markers = ignore_markers;
    unit
}

/// 공통 C-계열 괄호(`()[]{}`) · 문자열 · 주석 균형 스캐너 (Rust/TS/JS/Java/C++/C#/Go 공용)
pub fn check_delimiter_balance(
    path: &Path,
    content: &str,
    lang: LanguageKind,
) -> Vec<Diagnostic> {
    use crate::config::RuleCategory;
    use crate::diagnostic::{extract_line_snippet, Severity};

    let bytes = content.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut line = 1usize;
    let mut col = 1usize;
    let mut stack: Vec<(u8, Span)> = Vec::new();
    let mut diags = Vec::new();

    let mut in_line_comment = false;
    let mut block_comment_depth: usize = 0;
    let mut in_string: Option<u8> = None; // b'"', b'\'' (Go 백틱 포함)
    let mut in_js_template = false;
    let mut template_brace_stack: Vec<usize> = Vec::new();
    let allow_nested_block = lang == LanguageKind::Rust;
    let allow_js_template = matches!(
        lang,
        LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte
    );
    let allow_go_backtick = lang == LanguageKind::Go;
    let allow_regex = allow_js_template;
    let mut last_sig_byte: u8 = b'\n';
    let mut last_word = String::new();

    while i < n {
        let ch = bytes[i];
        if ch == b'\n' {
            in_line_comment = false;
            line += 1;
            col = 1;
            i += 1;
            continue;
        }

        if in_line_comment {
            i += 1;
            col += 1;
            continue;
        }

        if block_comment_depth > 0 {
            if allow_nested_block && ch == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                block_comment_depth += 1;
                i += 2;
                col += 2;
                continue;
            }
            if ch == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                block_comment_depth -= 1;
                i += 2;
                col += 2;
                continue;
            }
            i += 1;
            col += 1;
            continue;
        }

        // TS/JS/Svelte 중첩 템플릿 리터럴 (`... ${ ... `...` ... } ...`) 처리
        if in_js_template {
            if ch == b'\\' && i + 1 < n {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 2;
                }
                i += 2;
                continue;
            }
            if ch == b'$' && i + 1 < n && bytes[i + 1] == b'{' {
                template_brace_stack.push(stack.len());
                stack.push((b'{', Span::new(line, col + 1)));
                in_js_template = false;
                last_sig_byte = b'{';
                last_word.clear();
                i += 2;
                col += 2;
                continue;
            }
            if ch == b'`' {
                in_js_template = false;
                last_sig_byte = b'`';
                last_word.clear();
            }
            i += 1;
            col += 1;
            continue;
        }

        if let Some(q) = in_string {
            if ch == b'\\' && q != b'`' && i + 1 < n {
                if bytes[i + 1] == b'\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 2;
                }
                i += 2;
                continue;
            }
            if ch == q {
                in_string = None;
                last_sig_byte = q;
                last_word.clear();
            }
            i += 1;
            col += 1;
            continue;
        }

        // Rust raw string r#"..."# 스킵
        if lang == LanguageKind::Rust && ch == b'r' && i + 1 < n {
            let mut j = i + 1;
            let mut hashes = 0usize;
            while j < n && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < n && bytes[j] == b'"' {
                j += 1;
                let mut closed = false;
                while j < n {
                    if bytes[j] == b'\n' {
                        line += 1;
                        col = 1;
                        j += 1;
                        continue;
                    }
                    if bytes[j] == b'"' {
                        let mut k = 0usize;
                        while k < hashes && j + 1 + k < n && bytes[j + 1 + k] == b'#' {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            closed = true;
                            break;
                        }
                    }
                    j += 1;
                    col += 1;
                }
                if !closed {
                    diags.push(Diagnostic::new(
                        "SYN001",
                        RuleCategory::Syntax,
                        Severity::Error,
                        path,
                        Span::new(line, col),
                        "닫히지 않은 Rust Raw 문자열 리터럴(r#\"...\"#)입니다.",
                    ));
                }
                i = j;
                continue;
            }
        }

        // 주석 시작 및 TS/JS/Svelte 정규식 리터럴(/.../) 스킵
        if ch == b'/' && i + 1 < n {
            if bytes[i + 1] == b'/' {
                in_line_comment = true;
                i += 2;
                col += 2;
                continue;
            }
            if bytes[i + 1] == b'*' {
                block_comment_depth = 1;
                i += 2;
                col += 2;
                continue;
            }
            let prev_is_regex_keyword = matches!(
                last_word.as_str(),
                "return"
                    | "case"
                    | "throw"
                    | "typeof"
                    | "void"
                    | "delete"
                    | "in"
                    | "instanceof"
                    | "of"
                    | "yield"
                    | "await"
                    | "new"
                    | "else"
                    | "do"
            );
            if allow_regex
                && (prev_is_regex_keyword
                    || matches!(
                        last_sig_byte,
                        b'\n'
                            | b'('
                            | b'['
                            | b'{'
                            | b','
                            | b':'
                            | b';'
                            | b'='
                            | b'!'
                            | b'&'
                            | b'|'
                            | b'?'
                            | b'+'
                            | b'-'
                            | b'*'
                            | b'%'
                            | b'<'
                            | b'>'
                            | b'^'
                            | b'~'
                    ))
            {
                let mut j = i + 1;
                let mut in_class = false;
                let mut closed = false;
                while j < n && bytes[j] != b'\n' {
                    if bytes[j] == b'\\' && j + 1 < n {
                        j += 2;
                        continue;
                    }
                    if bytes[j] == b'[' {
                        in_class = true;
                    } else if bytes[j] == b']' {
                        in_class = false;
                    } else if bytes[j] == b'/' && !in_class {
                        j += 1;
                        while j < n && bytes[j].is_ascii_alphabetic() {
                            j += 1;
                        }
                        closed = true;
                        break;
                    }
                    j += 1;
                }
                if closed {
                    col += j - i;
                    i = j;
                    last_sig_byte = b')';
                    last_word.clear();
                    continue;
                }
            }
        }

        // 문자열 시작 (Rust 라이프타임 `'a` 오탐 방지, TS/JS 중첩 템플릿 리터럴 분리)
        if ch == b'`' && allow_js_template {
            in_js_template = true;
            i += 1;
            col += 1;
            continue;
        }
        if ch == b'"' || (ch == b'`' && allow_go_backtick) {
            in_string = Some(ch);
            i += 1;
            col += 1;
            continue;
        }
        if ch == b'\'' {
            if lang == LanguageKind::Rust {
                // Rust 문자 리터럴 ('a', '\n', '\x7f', '\u{...}')만 스킵하고 라이프타임('a)은 무시
                if i + 2 < n && bytes[i + 1] != b'\\' && bytes[i + 2] == b'\'' {
                    i += 3;
                    col += 3;
                    continue;
                }
                if i + 1 < n && bytes[i + 1] == b'\\' {
                    let mut j = i + 2;
                    while j < n && j < i + 12 && bytes[j] != b'\'' && bytes[j] != b'\n' {
                        j += 1;
                    }
                    if j < n && bytes[j] == b'\'' {
                        col += j - i + 1;
                        i = j + 1;
                        continue;
                    }
                }
                i += 1;
                col += 1;
                continue;
            } else {
                in_string = Some(b'\'');
                i += 1;
                col += 1;
                continue;
            }
        }

        // 괄호 균형 검사
        match ch {
            b'(' | b'[' | b'{' => stack.push((ch, Span::new(line, col))),
            b')' | b']' | b'}' => {
                let expected = match ch {
                    b')' => b'(',
                    b']' => b'[',
                    _ => b'{',
                };
                match stack.pop() {
                    Some((open, _)) if open == expected => {
                        if ch == b'}' && template_brace_stack.last() == Some(&stack.len()) {
                            template_brace_stack.pop();
                            in_js_template = true;
                            last_sig_byte = b'}';
                            last_word.clear();
                            i += 1;
                            col += 1;
                            continue;
                        }
                    }
                    Some((open, open_span)) => {
                        let mut d = Diagnostic::new(
                            "SYN002",
                            RuleCategory::Syntax,
                            Severity::Error,
                            path,
                            Span::new(line, col),
                            format!(
                                "괄호 짝이 맞지 않습니다: '{}'({}:{})가 열렸으나 '{}'로 닫혔습니다.",
                                open as char, open_span.line, open_span.col, ch as char
                            ),
                        );
                        if let Some(sn) = extract_line_snippet(content, line) {
                            d = d.with_snippet(sn);
                        }
                        diags.push(d);
                    }
                    None => {
                        let mut d = Diagnostic::new(
                            "SYN002",
                            RuleCategory::Syntax,
                            Severity::Error,
                            path,
                            Span::new(line, col),
                            format!("여는 괄호 없이 닫는 괄호 '{}'가 나타났습니다.", ch as char),
                        );
                        if let Some(sn) = extract_line_snippet(content, line) {
                            d = d.with_snippet(sn);
                        }
                        diags.push(d);
                    }
                }
            }
            _ => {}
        }

        if ch.is_ascii_alphanumeric() || ch == b'_' || ch == b'$' {
            if !last_sig_byte.is_ascii_alphanumeric() && last_sig_byte != b'_' && last_sig_byte != b'$' {
                last_word.clear();
            }
            if last_word.len() < 24 {
                last_word.push(ch as char);
            }
            last_sig_byte = ch;
        } else if !matches!(ch, b' ' | b'\t' | b'\r') {
            last_word.clear();
            last_sig_byte = ch;
        } else if !last_word.is_empty() {
            // 공백 뒤에 키워드가 유지되도록 last_word는 보존하고 경계만 표시
            last_sig_byte = b' ';
        }
        i += 1;
        col += 1;
    }

    if block_comment_depth > 0 {
        diags.push(Diagnostic::new(
            "SYN003",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(line, 1),
            "닫히지 않은 블록 주석(/* ... */)이 있습니다.",
        ));
    }
    if in_js_template {
        diags.push(Diagnostic::new(
            "SYN001",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(line, 1),
            "닫히지 않은 템플릿 문자열 리터럴(`)이 있습니다.",
        ));
    }
    if let Some(q) = in_string {
        diags.push(Diagnostic::new(
            "SYN001",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(line, 1),
            format!("닫히지 않은 문자열 리터럴({})이 있습니다.", q as char),
        ));
    }
    if let Some((open, open_span)) = stack.last() {
        let mut d = Diagnostic::new(
            "SYN002",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            *open_span,
            format!("열린 괄호 '{}'가 파일 끝까지 닫히지 않았습니다.", *open as char),
        );
        if let Some(sn) = extract_line_snippet(content, open_span.line) {
            d = d.with_snippet(sn);
        }
        diags.push(d);
    }

    diags
}

#[cfg(test)]
mod delimiter_tests {
    use super::*;

    #[test]
    fn nested_js_template_literals_are_balanced() {
        let code = r#"
const lines = [
  `- **수정 대상 파일**: ${report.triggerFiles.map((f) => `\`${f}\``).join(', ')}`,
  `  - \`${art}\``,
];
"#;
        let diags = check_delimiter_balance(Path::new("nested.ts"), code, LanguageKind::TypeScript);
        assert!(diags.is_empty(), "중첩 템플릿 리터럴 오탐: {diags:?}");
    }

    #[test]
    fn regex_after_return_keyword_is_skipped() {
        let code = r#"
function isTableCaptionText(text: string): boolean {
  return /^(?:\[?\s*표\s*[\dⅠ-Ⅹ-]|<\s*표\s*[\d]|Table\s+\d)/i.test(text);
}
"#;
        let diags = check_delimiter_balance(Path::new("regex.ts"), code, LanguageKind::TypeScript);
        assert!(diags.is_empty(), "return 뒤 정규식 리터럴 오탐: {diags:?}");
    }

    #[test]
    fn utf16_le_bom_source_is_decoded_without_syntax_false_positives() {
        let src = "/**\n * 1) doc\n */\nexport const ok = (1 + 2);\n";
        let mut bytes = vec![0xFFu8, 0xFEu8];
        for u in src.encode_utf16() {
            bytes.extend_from_slice(&u.to_le_bytes());
        }
        let unit = parse_file(
            Path::new("utf16.ts"),
            "utf16.ts",
            LanguageKind::TypeScript,
            &bytes,
            String::new(),
        );
        assert!(
            unit.syntax_diagnostics.is_empty(),
            "UTF-16 LE BOM 파싱 오탐: {:?}",
            unit.syntax_diagnostics
        );
    }
}
