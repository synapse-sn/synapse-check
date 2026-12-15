//! 크로스-언어 계약 검증 규칙:
//! 1) 프론트엔드 TS/Svelte `invoke("cmd")` <-> Rust `#[tauri::command] fn cmd` 대조
//! 2) Bun FFI `dlopen(..., { sym: ... })` <-> Rust `#[no_mangle] pub extern "C" fn sym` 대조

use std::collections::HashSet;

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity};
use crate::parsers::{LanguageKind, ParsedUnit, SymbolKind};

pub fn check_cross_language_contracts(units: &[ParsedUnit]) -> Vec<Diagnostic> {
    let mut tauri_commands: HashSet<String> = HashSet::new();
    let mut extern_c_fns: HashSet<String> = HashSet::new();
    let mut has_rust_files = false;

    for u in units {
        if u.lang == LanguageKind::Rust {
            has_rust_files = true;
            for sym in &u.symbols {
                match sym.kind {
                    SymbolKind::TauriCommand => {
                        tauri_commands.insert(sym.name.clone());
                    }
                    SymbolKind::ExternCFn => {
                        extern_c_fns.insert(sym.name.clone());
                    }
                    _ => {}
                }
            }
        }
    }

    if !has_rust_files {
        return Vec::new();
    }

    let mut diags = Vec::new();
    for u in units {
        if !matches!(
            u.lang,
            LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte
        ) {
            continue;
        }
        for sym in &u.symbols {
            if sym.kind == SymbolKind::TauriInvokeCall
                && !tauri_commands.is_empty()
                && !tauri_commands.contains(&sym.name)
            {
                diags.push(
                    Diagnostic::new(
                        "CON001",
                        RuleCategory::Contract,
                        Severity::Error,
                        &u.path,
                        sym.span,
                        format!(
                            "Tauri IPC 계약 위반: invoke(\"{}\")에 대응하는 Rust #[tauri::command] 함수가 없습니다.",
                            sym.name
                        ),
                    )
                    .with_hint("Rust 백엔드에 #[tauri::command] 함수를 선언하거나 커맨드 이름 오타를 수정하세요."),
                );
            }
            if sym.kind == SymbolKind::FfiSymbolRef
                && !extern_c_fns.is_empty()
                && !extern_c_fns.contains(&sym.name)
            {
                diags.push(
                    Diagnostic::new(
                        "CON002",
                        RuleCategory::Contract,
                        Severity::Error,
                        &u.path,
                        sym.span,
                        format!(
                            "FFI 심볼 계약 위반: dlopen 심볼 '{}'에 대응하는 Rust #[no_mangle] extern \"C\" 함수가 없습니다.",
                            sym.name
                        ),
                    )
                    .with_hint("Rust lib.rs의 #[no_mangle] pub extern \"C\" fn 이름과 일치시켜 주세요."),
                );
            }
        }
    }
    diags
}
