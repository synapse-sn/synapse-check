//! C-계열 6대 언어(Rust, TypeScript/JS, Java, C/C++, C#, Go) 통합 스캐너 & 심볼 추출기

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::{check_delimiter_balance, ImportRef, LanguageKind, ParsedUnit, SymbolDecl, SymbolKind};

pub fn parse_clike(
    path: &Path,
    rel_path: &str,
    lang: LanguageKind,
    content: &str,
    sha256: String,
) -> ParsedUnit {
    let mut diags = check_delimiter_balance(path, content, lang);
    let mut imports = Vec::new();
    let mut symbols = Vec::new();

    match lang {
        LanguageKind::TypeScript | LanguageKind::JavaScript => {
            extract_ts_js(content, &mut imports, &mut symbols);
        }
        LanguageKind::Rust => {
            extract_rust(content, &mut imports, &mut symbols);
        }
        LanguageKind::Cpp => {
            extract_cpp(path, content, &mut imports, &mut symbols, &mut diags);
        }
        LanguageKind::Java => {
            extract_java(path, content, &mut imports, &mut symbols, &mut diags);
        }
        LanguageKind::CSharp => {
            extract_csharp(content, &mut imports, &mut symbols);
        }
        LanguageKind::Go => {
            extract_go(content, &mut imports, &mut symbols);
        }
        _ => {}
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang,
        sha256,
        content: content.to_string(),
        imports,
        symbols,
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}

/// TypeScript / JavaScript: import/export, 함수·타입 선언, Tauri invoke & FFI dlopen 심볼 추출
pub fn extract_ts_js(content: &str, imports: &mut Vec<ImportRef>, symbols: &mut Vec<SymbolDecl>) {
    let mut in_dlopen_symbols = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        // import ... from "..." 또는 export ... from "..."
        if (line.starts_with("import ") || line.starts_with("export ")) && line.contains(" from ") {
            if let Some(spec) = extract_quoted_after(line, " from ") {
                imports.push(ImportRef {
                    is_relative: spec.starts_with('.'),
                    specifier: spec,
                    span: Span::new(line_no, 1),
                });
            }
        } else if line.starts_with("import \"") || line.starts_with("import '") {
            if let Some(spec) = extract_first_quoted(line) {
                imports.push(ImportRef {
                    is_relative: spec.starts_with('.'),
                    specifier: spec,
                    span: Span::new(line_no, 1),
                });
            }
        }

        // export function / class / interface / type / const 선언 추출
        let is_exp = line.starts_with("export ");
        let body = line
            .strip_prefix("export ")
            .unwrap_or(line)
            .strip_prefix("default ")
            .unwrap_or_else(|| line.strip_prefix("export ").unwrap_or(line))
            .strip_prefix("async ")
            .unwrap_or_else(|| line.strip_prefix("export ").unwrap_or(line));

        if let Some(rest) = body.strip_prefix("function ") {
            if let Some(name) = take_ident(rest) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::Function,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: is_exp,
                });
            }
        } else if let Some(rest) = body
            .strip_prefix("interface ")
            .or_else(|| body.strip_prefix("type "))
            .or_else(|| body.strip_prefix("class "))
        {
            if let Some(name) = take_ident(rest) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: is_exp,
                });
            }
        }

        // Tauri IPC invoke("command_name") 호출 수집 (크로스-언어 계약 검증용)
        if let Some(pos) = line.find("invoke") {
            let after = &line[pos + 6..];
            if after.starts_with('(') || after.starts_with('<') {
                if let Some(open_p) = after.find('(') {
                    if let Some(cmd) = extract_first_quoted(&after[open_p + 1..]) {
                        symbols.push(SymbolDecl {
                            name: cmd,
                            kind: SymbolKind::TauriInvokeCall,
                            signature: line.to_string(),
                            span: Span::new(line_no, pos + 1),
                            is_exported: false,
                        });
                    }
                }
            }
        }

        // Bun FFI dlopen(..., { symbol_name: { ... } }) 심볼 수집
        if line.contains("dlopen(") {
            in_dlopen_symbols = true;
        }
        if in_dlopen_symbols {
            if line.contains("});") {
                in_dlopen_symbols = false;
            } else if let Some((left, right)) = line.split_once(':') {
                let sym = left.trim().trim_matches('"').trim_matches('\'');
                if right.trim().starts_with('{')
                    && sym.starts_with("snn_")
                    && sym.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
                {
                    symbols.push(SymbolDecl {
                        name: sym.to_string(),
                        kind: SymbolKind::FfiSymbolRef,
                        signature: line.to_string(),
                        span: Span::new(line_no, 1),
                        is_exported: false,
                    });
                }
            }
        }
    }
}

/// Rust: `mod`/`use`, `#[tauri::command]`, `#[no_mangle] pub extern "C" fn`, 함수/구조체/트레이트 수집
fn extract_rust(content: &str, imports: &mut Vec<ImportRef>, symbols: &mut Vec<SymbolDecl>) {
    let mut pending_tauri_cmd = false;
    let mut pending_no_mangle = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }

        if line.contains("#[tauri::command") {
            pending_tauri_cmd = true;
            continue;
        }
        if line.contains("#[no_mangle]") {
            pending_no_mangle = true;
            continue;
        }

        if let Some(rest) = line.strip_prefix("mod ").or_else(|| line.strip_prefix("pub mod ")) {
            if rest.ends_with(';') {
                if let Some(mod_name) = take_ident(rest) {
                    imports.push(ImportRef {
                        specifier: format!("./{mod_name}.rs"),
                        span: Span::new(line_no, 1),
                        is_relative: true,
                    });
                }
            }
        }

        let is_pub = line.starts_with("pub ");
        let is_extern_c = line.contains("extern \"C\" fn ");
        if let Some(fn_pos) = line.find("fn ") {
            let after = &line[fn_pos + 3..];
            if let Some(name) = take_ident(after) {
                let kind = if pending_tauri_cmd {
                    SymbolKind::TauriCommand
                } else if pending_no_mangle || is_extern_c {
                    SymbolKind::ExternCFn
                } else {
                    SymbolKind::Function
                };
                symbols.push(SymbolDecl {
                    name,
                    kind,
                    signature: line.to_string(),
                    span: Span::new(line_no, fn_pos + 1),
                    is_exported: is_pub || pending_tauri_cmd || is_extern_c,
                });
                pending_tauri_cmd = false;
                pending_no_mangle = false;
            }
        } else if let Some(pos) = line.find("struct ").or_else(|| line.find("enum ")) {
            let kw_len = if line[pos..].starts_with("struct ") { 7 } else { 5 };
            if let Some(name) = take_ident(&line[pos + kw_len..]) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: line.to_string(),
                    span: Span::new(line_no, pos + 1),
                    is_exported: is_pub,
                });
            }
        } else if let Some(pos) = line.find("trait ") {
            if let Some(name) = take_ident(&line[pos + 6..]) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TraitOrInterface,
                    signature: line.to_string(),
                    span: Span::new(line_no, pos + 1),
                    is_exported: is_pub,
                });
            }
        } else if !line.starts_with("#[") {
            pending_tauri_cmd = false;
            pending_no_mangle = false;
        }
    }
}

/// C/C++: `#include "..."` 로컬 헤더 추출 및 `#if`/`#endif` 전처리기 짝 검증
fn extract_cpp(
    path: &Path,
    content: &str,
    imports: &mut Vec<ImportRef>,
    symbols: &mut Vec<SymbolDecl>,
    diags: &mut Vec<Diagnostic>,
) {
    let mut if_stack: Vec<usize> = Vec::new();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.starts_with("#include") {
            if let Some(q) = extract_first_quoted(line) {
                imports.push(ImportRef {
                    is_relative: true,
                    specifier: format!("./{q}"),
                    span: Span::new(line_no, 1),
                });
            }
        } else if line.starts_with("#if") {
            if_stack.push(line_no);
        } else if line.starts_with("#endif") {
            if if_stack.pop().is_none() {
                diags.push(Diagnostic::new(
                    "SYN010",
                    RuleCategory::Syntax,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "대응하는 #if 없이 #endif 전처리기가 나타났습니다.",
                ));
            }
        } else if let Some(rest) = line
            .strip_prefix("class ")
            .or_else(|| line.strip_prefix("struct "))
        {
            if let Some(name) = take_ident(rest) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: true,
                });
            }
        }
    }
    if let Some(open_line) = if_stack.last() {
        let mut d = Diagnostic::new(
            "SYN010",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(*open_line, 1),
            format!("{open_line}번 줄의 #if 전처리기가 #endif로 닫히지 않았습니다."),
        );
        if let Some(sn) = extract_line_snippet(content, *open_line) {
            d = d.with_snippet(sn);
        }
        diags.push(d);
    }
}

/// Java: `public class` 이름 ↔ 파일명 일치 검증 및 심볼 수집
fn extract_java(
    path: &Path,
    content: &str,
    imports: &mut Vec<ImportRef>,
    symbols: &mut Vec<SymbolDecl>,
    diags: &mut Vec<Diagnostic>,
) {
    let expected_stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw_line).trim();
        if let Some(rest) = line.strip_prefix("import ") {
            let spec = rest.trim_end_matches(';').trim().to_string();
            if !spec.is_empty() {
                imports.push(ImportRef {
                    specifier: spec,
                    span: Span::new(line_no, 1),
                    is_relative: false,
                });
            }
        } else if let Some(rest) = line
            .strip_prefix("public class ")
            .or_else(|| line.strip_prefix("public interface "))
            .or_else(|| line.strip_prefix("public enum "))
            .or_else(|| line.strip_prefix("public record "))
        {
            if let Some(name) = take_ident(rest) {
                if !expected_stem.is_empty() && name != expected_stem {
                    diags.push(Diagnostic::new(
                        "SYN011",
                        RuleCategory::Syntax,
                        Severity::Error,
                        path,
                        Span::new(line_no, 1),
                        format!(
                            "Java public 타입 이름('{name}')이 파일명('{expected_stem}.java')과 일치하지 않습니다."
                        ),
                    ));
                }
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: true,
                });
            }
        }
    }
}

/// C#: `using` 및 `class`/`interface`/`record` 심볼 수집
fn extract_csharp(content: &str, imports: &mut Vec<ImportRef>, symbols: &mut Vec<SymbolDecl>) {
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw_line).trim();
        if let Some(rest) = line.strip_prefix("using ") {
            if !rest.contains('(') {
                let spec = rest.trim_end_matches(';').trim().to_string();
                if !spec.is_empty() {
                    imports.push(ImportRef {
                        specifier: spec,
                        span: Span::new(line_no, 1),
                        is_relative: false,
                    });
                }
            }
        } else if let Some(pos) = line
            .find("class ")
            .or_else(|| line.find("interface "))
            .or_else(|| line.find("record "))
        {
            let kw_len = if line[pos..].starts_with("interface ") {
                10
            } else if line[pos..].starts_with("record ") {
                7
            } else {
                6
            };
            if let Some(name) = take_ident(&line[pos + kw_len..]) {
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::TypeOrStruct,
                    signature: line.to_string(),
                    span: Span::new(line_no, pos + 1),
                    is_exported: line.starts_with("public "),
                });
            }
        }
    }
}

/// Go: `import`, `func`, `type ... struct/interface` 심볼 수집
fn extract_go(content: &str, imports: &mut Vec<ImportRef>, symbols: &mut Vec<SymbolDecl>) {
    let mut in_import_block = false;
    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = strip_inline_comment(raw_line).trim();
        if line.starts_with("import (") {
            in_import_block = true;
            continue;
        }
        if in_import_block {
            if line.starts_with(')') {
                in_import_block = false;
                continue;
            }
            if let Some(q) = extract_first_quoted(line) {
                imports.push(ImportRef {
                    is_relative: q.starts_with('.'),
                    specifier: q,
                    span: Span::new(line_no, 1),
                });
            }
            continue;
        }
        if line.starts_with("import \"") {
            if let Some(q) = extract_first_quoted(line) {
                imports.push(ImportRef {
                    is_relative: q.starts_with('.'),
                    specifier: q,
                    span: Span::new(line_no, 1),
                });
            }
        } else if let Some(rest) = line.strip_prefix("func ") {
            let after_recv = if rest.starts_with('(') {
                rest.find(')').map(|p| rest[p + 1..].trim()).unwrap_or(rest)
            } else {
                rest
            };
            if let Some(name) = take_ident(after_recv) {
                let is_exp = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                symbols.push(SymbolDecl {
                    name,
                    kind: SymbolKind::Function,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: is_exp,
                });
            }
        } else if let Some(rest) = line.strip_prefix("type ") {
            if let Some(name) = take_ident(rest) {
                let kind = if rest.contains("interface") {
                    SymbolKind::TraitOrInterface
                } else {
                    SymbolKind::TypeOrStruct
                };
                let is_exp = name.chars().next().is_some_and(|c| c.is_ascii_uppercase());
                symbols.push(SymbolDecl {
                    name,
                    kind,
                    signature: line.to_string(),
                    span: Span::new(line_no, 1),
                    is_exported: is_exp,
                });
            }
        }
    }
}

pub fn strip_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut in_q: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let ch = bytes[i];
        if let Some(q) = in_q {
            if ch == b'\\' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if ch == q {
                in_q = None;
            }
        } else {
            if ch == b'"' || ch == b'\'' || ch == b'`' {
                in_q = Some(ch);
            } else if ch == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                return &line[..i];
            }
        }
        i += 1;
    }
    line
}

pub fn take_ident(s: &str) -> Option<String> {
    let trimmed = s.trim_start();
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        if idx == 0 {
            if !(ch.is_ascii_alphabetic() || ch == '_' || ch == '$') {
                return None;
            }
        } else if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == '$') {
            break;
        }
        end = idx + ch.len_utf8();
    }
    if end == 0 {
        None
    } else {
        Some(trimmed[..end].to_string())
    }
}

pub fn extract_first_quoted(s: &str) -> Option<String> {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' || bytes[i] == b'\'' {
            let q = bytes[i];
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() {
                if bytes[j] == b'\\' {
                    j += 2;
                    continue;
                }
                if bytes[j] == q {
                    return Some(s[start..j].to_string());
                }
                j += 1;
            }
            return None;
        }
        i += 1;
    }
    None
}

pub fn extract_quoted_after(s: &str, marker: &str) -> Option<String> {
    let pos = s.find(marker)?;
    extract_first_quoted(&s[pos + marker.len()..])
}
