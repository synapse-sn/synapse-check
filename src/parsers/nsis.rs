//! 3대 시스템 체커 #3: NSIS 인스톨러 스크립트(`.nsi` / `.nsh`) 블록 및 경로 검증기

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity, Span};
use crate::parsers::clike::extract_first_quoted;
use crate::parsers::{ImportRef, LanguageKind, ParsedUnit};

pub fn parse_nsis(path: &Path, rel_path: &str, content: &str, sha256: String) -> ParsedUnit {
    let mut diags = Vec::new();
    let mut imports = Vec::new();
    let mut section_open: Option<usize> = None;
    let mut func_open: Option<usize> = None;
    let mut if_stack: Vec<usize> = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line
            .split(';')
            .next()
            .unwrap_or("")
            .split('#')
            .next()
            .unwrap_or("")
            .trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();

        if lower.starts_with("section ") || lower == "section" {
            if let Some(prev) = section_open {
                diags.push(Diagnostic::new(
                    "SYS020",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    format!("이전 Section({prev}줄)이 SectionEnd 없이 중첩되었습니다."),
                ));
            }
            section_open = Some(line_no);
        } else if lower == "sectionend" {
            if section_open.take().is_none() {
                diags.push(Diagnostic::new(
                    "SYS020",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "대응하는 Section 없이 SectionEnd가 나타났습니다.",
                ));
            }
        } else if lower.starts_with("function ") {
            if let Some(prev) = func_open {
                diags.push(Diagnostic::new(
                    "SYS021",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    format!("이전 Function({prev}줄)이 FunctionEnd 없이 중첩되었습니다."),
                ));
            }
            func_open = Some(line_no);
        } else if lower == "functionend" {
            if func_open.take().is_none() {
                diags.push(Diagnostic::new(
                    "SYS021",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "대응하는 Function 없이 FunctionEnd가 나타났습니다.",
                ));
            }
        } else if lower.starts_with("!if") {
            if_stack.push(line_no);
        } else if lower == "!endif" {
            if if_stack.pop().is_none() {
                diags.push(Diagnostic::new(
                    "SYS022",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(line_no, 1),
                    "대응하는 !if 없이 !endif가 나타났습니다.",
                ));
            }
        } else if lower.starts_with("!include ") {
            if let Some(target) = extract_first_quoted(line)
                .or_else(|| line.split_whitespace().nth(1).map(|s| s.to_string()))
            {
                if target.starts_with('.') || target.contains('\\') || target.contains('/') {
                    imports.push(ImportRef {
                        is_relative: true,
                        specifier: target,
                        span: Span::new(line_no, 1),
                    });
                }
            }
        }
    }

    if let Some(l) = section_open {
        diags.push(Diagnostic::new(
            "SYS020",
            RuleCategory::System,
            Severity::Error,
            path,
            Span::new(l, 1),
            format!("NSIS Section({l}줄)이 SectionEnd로 닫히지 않았습니다."),
        ));
    }
    if let Some(l) = func_open {
        diags.push(Diagnostic::new(
            "SYS021",
            RuleCategory::System,
            Severity::Error,
            path,
            Span::new(l, 1),
            format!("NSIS Function({l}줄)이 FunctionEnd로 닫히지 않았습니다."),
        ));
    }
    if let Some(l) = if_stack.last() {
        diags.push(Diagnostic::new(
            "SYS022",
            RuleCategory::System,
            Severity::Error,
            path,
            Span::new(*l, 1),
            format!("NSIS !if({l}줄)이 !endif로 닫히지 않았습니다."),
        ));
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::Nsis,
        sha256,
        content: content.to_string(),
        imports,
        symbols: Vec::new(),
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}
