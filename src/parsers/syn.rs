//! 시냅스 제어 언어(`.syn`) 정책·불변식·와이어 정적 문법 파서

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity, Span};
use crate::parsers::clike::take_ident;
use crate::parsers::{check_delimiter_balance, LanguageKind, ParsedUnit, SymbolDecl, SymbolKind};

pub fn parse_syn(path: &Path, rel_path: &str, content: &str, sha256: String) -> ParsedUnit {
    let mut diags = check_delimiter_balance(path, content, LanguageKind::Rust);
    let mut symbols = Vec::new();
    let mut has_any_decl = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        for kw in ["policy ", "invariant ", "native fn ", "wire ", "fn "] {
            if let Some(rest) = line.strip_prefix(kw) {
                has_any_decl = true;
                if let Some(name) = take_ident(rest) {
                    symbols.push(SymbolDecl {
                        name,
                        kind: SymbolKind::Function,
                        signature: line.to_string(),
                        span: Span::new(line_no, 1),
                        is_exported: true,
                    });
                }
            }
        }
    }

    if !content.trim().is_empty() && !has_any_decl {
        diags.push(Diagnostic::new(
            "SYN040",
            RuleCategory::Syntax,
            Severity::Warning,
            path,
            Span::new(1, 1),
            ".syn 파일에 policy / invariant / native fn / wire 선언이 발견되지 않았습니다.",
        ));
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::Syn,
        sha256,
        content: content.to_string(),
        imports: Vec::new(),
        symbols,
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}
