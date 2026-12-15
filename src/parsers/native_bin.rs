//! 3대 시스템 체커 #2: PE / ELF / Mach-O 네이티브 바이너리 헤더 무결성 및 아키텍처 검증기

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity, Span};
use crate::parsers::{LanguageKind, ParsedUnit};

pub fn parse_native_binary(
    path: &Path,
    rel_path: &str,
    bytes: &[u8],
    sha256: String,
) -> ParsedUnit {
    let mut diags = Vec::new();
    let ext = path
        .extension()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();

    if bytes.len() < 64 {
        diags.push(Diagnostic::new(
            "SYS010",
            RuleCategory::System,
            Severity::Error,
            path,
            Span::new(1, 1),
            format!("네이티브 바이너리가 손상되었거나 크기가 너무 작습니다 ({} bytes).", bytes.len()),
        ));
    } else if ext == "dll" || ext == "exe" {
        // PE 헤더 검증: MZ (0x4D 0x5A) -> e_lfanew -> PE\0\0 -> Machine
        if !bytes.starts_with(b"MZ") {
            diags.push(Diagnostic::new(
                "SYS011",
                RuleCategory::System,
                Severity::Error,
                path,
                Span::new(1, 1),
                "유효한 Windows PE(MZ) 매직 헤더가 아닙니다.",
            ));
        } else {
            let pe_off = u32::from_le_bytes([bytes[0x3c], bytes[0x3d], bytes[0x3e], bytes[0x3f]]) as usize;
            if pe_off + 6 > bytes.len() || &bytes[pe_off..pe_off + 4] != b"PE\0\0" {
                diags.push(Diagnostic::new(
                    "SYS011",
                    RuleCategory::System,
                    Severity::Error,
                    path,
                    Span::new(1, 1),
                    "PE 시그니처(PE\\0\\0)가 손상되었습니다.",
                ));
            } else {
                let machine = u16::from_le_bytes([bytes[pe_off + 4], bytes[pe_off + 5]]);
                if !matches!(machine, 0x8664 | 0xAA64 | 0x014c) {
                    diags.push(Diagnostic::new(
                        "SYS012",
                        RuleCategory::System,
                        Severity::Warning,
                        path,
                        Span::new(1, 1),
                        format!("알 수 없는 PE 아키텍처 코드입니다: 0x{machine:04x}"),
                    ));
                }
            }
        }
    } else if ext == "so" {
        if !bytes.starts_with(b"\x7fELF") {
            diags.push(Diagnostic::new(
                "SYS011",
                RuleCategory::System,
                Severity::Error,
                path,
                Span::new(1, 1),
                "유효한 Linux ELF(\\x7fELF) 공유 라이브러리 헤더가 아닙니다.",
            ));
        }
    } else if ext == "dylib" {
        let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let valid_macho = matches!(
            magic,
            0xFEEDFACE | 0xCEFAEDFE | 0xFEEDFACF | 0xCFFAEDFE | 0xCAFEBABE | 0xBEBAFECA
        );
        if !valid_macho {
            diags.push(Diagnostic::new(
                "SYS011",
                RuleCategory::System,
                Severity::Error,
                path,
                Span::new(1, 1),
                "유효한 macOS Mach-O dylib 헤더가 아닙니다.",
            ));
        }
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::NativeBinary,
        sha256,
        content: String::new(),
        imports: Vec::new(),
        symbols: Vec::new(),
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}
