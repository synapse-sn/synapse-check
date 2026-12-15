//! Python (`.py`) 들여쓰기·괄호·상대 import·타입 힌트 파서

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::clike::take_ident;
use crate::parsers::{ImportRef, LanguageKind, ParsedUnit, SymbolDecl, SymbolKind};

pub fn parse_python(path: &Path, rel_path: &str, content: &str, sha256: String) -> ParsedUnit {
    let mut diags = Vec::new();
    let mut imports = Vec::new();
    let mut symbols = Vec::new();

    let mut stack: Vec<(u8, Span)> = Vec::new();
    let mut in_triple: Option<&str> = None;
    let mut seen_tab_indent = false;
    let mut seen_space_indent = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;

        // 탭/스페이스 혼용 들여쓰기 검사 (삼중 따옴표 바깥)
        if in_triple.is_none() && !raw_line.trim().is_empty() && !raw_line.trim_start().starts_with('#') {
            let leading: String = raw_line
                .chars()
                .take_while(|c| *c == ' ' || *c == '\t')
                .collect();
            if leading.contains('\t') && leading.contains(' ') {
                let mut d = Diagnostic::new(
                    "SYN030",
                    RuleCategory::Syntax,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "Python 한 줄에 탭과 스페이스 들여쓰기가 혼용되었습니다.",
                );
                if let Some(sn) = extract_line_snippet(content, line_no) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            } else if leading.contains('\t') {
                seen_tab_indent = true;
            } else if leading.contains(' ') {
                seen_space_indent = true;
            }
        }

        // 삼중 따옴표 및 문자열/주석 스킵하며 괄호 균형 검사
        let bytes = raw_line.as_bytes();
        let mut i = 0usize;
        let mut in_q: Option<u8> = None;
        while i < bytes.len() {
            if let Some(tq) = in_triple {
                if bytes[i..].starts_with(tq.as_bytes()) {
                    in_triple = None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            if let Some(q) = in_q {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                    continue;
                }
                if bytes[i] == q {
                    in_q = None;
                }
                i += 1;
                continue;
            }
            if bytes[i..].starts_with(b"\"\"\"") {
                in_triple = Some("\"\"\"");
                i += 3;
                continue;
            }
            if bytes[i..].starts_with(b"'''") {
                in_triple = Some("'''");
                i += 3;
                continue;
            }
            let ch = bytes[i];
            if ch == b'#' {
                break;
            }
            if ch == b'"' || ch == b'\'' {
                in_q = Some(ch);
                i += 1;
                continue;
            }
            match ch {
                b'(' | b'[' | b'{' => stack.push((ch, Span::new(line_no, i + 1))),
                b')' | b']' | b'}' => {
                    let expected = match ch {
                        b')' => b'(',
                        b']' => b'[',
                        _ => b'{',
                    };
                    match stack.pop() {
                        Some((open, _)) if open == expected => {}
                        _ => diags.push(Diagnostic::new(
                            "SYN002",
                            RuleCategory::Syntax,
                            Severity::Error,
                            path,
                            Span::new(line_no, i + 1),
                            format!("Python 괄호 짝이 맞지 않습니다: '{}'", ch as char),
                        )),
                    }
                }
                _ => {}
            }
            i += 1;
        }

        if in_triple.is_some() {
            continue;
        }
        let trimmed = raw_line.trim();
        if let Some(rest) = trimmed.strip_prefix("from ") {
            if let Some((mod_part, _)) = rest.split_once(" import ") {
                let m = mod_part.trim();
                imports.push(ImportRef {
                    is_relative: m.starts_with('.'),
                    specifier: m.to_string(),
                    span: Span::new(line_no, 1),
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("import ") {
            for item in rest.split(',') {
                let m = item.split_whitespace().next().unwrap_or("").trim();
                if !m.is_empty() {
                    imports.push(ImportRef {
                        is_relative: false,
                        specifier: m.to_string(),
                        span: Span::new(line_no, 1),
                    });
                }
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("def ")
            .or_else(|| trimmed.strip_prefix("async def "))
        {
            if let Some(name) = take_ident(rest) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::Function,
                    signature: trimmed.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: !trimmed.starts_with("def _"),
                });
            }
        } else if let Some(rest) = trimmed.strip_prefix("class ") {
            if let Some(name) = take_ident(rest) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: trimmed.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: true,
                });
            }
        }
    }

    if seen_tab_indent && seen_space_indent {
        diags.push(Diagnostic::new(
            "SYN031",
            RuleCategory::Syntax,
            Severity::Warning,
            path,
            Span::new(1, 1),
            "Python 파일 전체에서 탭 들여쓰기와 스페이스 들여쓰기가 혼용되어 있습니다.",
        ));
    }
    if let Some((open, sp)) = stack.last() {
        diags.push(Diagnostic::new(
            "SYN002",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            *sp,
            format!("Python 열린 괄호 '{}'가 닫히지 않았습니다.", *open as char),
        ));
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::Python,
        sha256,
        content: content.to_string(),
        imports,
        symbols,
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}
