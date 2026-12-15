//! Svelte 5 (`.svelte`) 템플릿 블록(`{#if}`/`{#each}`/`{#await}`) + `<script>` TS/JS 위임 파서

use std::path::Path;

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity, Span};
use crate::parsers::clike::extract_ts_js;
use crate::parsers::{check_delimiter_balance, ImportRef, LanguageKind, ParsedUnit, SymbolDecl};

pub fn parse_svelte(path: &Path, rel_path: &str, content: &str, sha256: String) -> ParsedUnit {
    let mut diags = Vec::new();
    let mut imports: Vec<ImportRef> = Vec::new();
    let mut symbols: Vec<SymbolDecl> = Vec::new();

    // 1) <script> ... </script> 추출 후 TS/JS 구문·import·심볼 검사 위임
    if let Some(script_body) = extract_tag_body(content, "script") {
        let mut script_diags = check_delimiter_balance(path, &script_body, LanguageKind::TypeScript);
        diags.append(&mut script_diags);
        extract_ts_js(&script_body, &mut imports, &mut symbols);
    } else if content.contains("<script") && !content.contains("</script>") {
        diags.push(Diagnostic::new(
            "SYN020",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(1, 1),
            "Svelte <script> 태그가 </script>로 닫히지 않았습니다.",
        ));
    }

    if content.contains("<style") && !content.contains("</style>") {
        diags.push(Diagnostic::new(
            "SYN021",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(1, 1),
            "Svelte <style> 태그가 </style>로 닫히지 않았습니다.",
        ));
    }

    // 2) Svelte 템플릿 블록 짝 검증 ({#if}...{/if}, {#each}...{/each}, {#await}...{/await}, {#key}...{/key})
    let mut block_stack: Vec<(&str, usize)> = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let line_no = idx + 1;
        for (open_tok, kind) in [
            ("{#if ", "if"),
            ("{#each ", "each"),
            ("{#await ", "await"),
            ("{#key ", "key"),
            ("{#snippet ", "snippet"),
        ] {
            if line.contains(open_tok) {
                block_stack.push((kind, line_no));
            }
        }
        for (close_tok, kind) in [
            ("{/if}", "if"),
            ("{/each}", "each"),
            ("{/await}", "await"),
            ("{/key}", "key"),
            ("{/snippet}", "snippet"),
        ] {
            if line.contains(close_tok) {
                match block_stack.pop() {
                    Some((open_k, _)) if open_k == kind => {}
                    Some((open_k, open_l)) => diags.push(Diagnostic::new(
                        "SYN022",
                        RuleCategory::Syntax,
                        Severity::Error,
                        path,
                        Span::new(line_no, 1),
                        format!(
                            "Svelte 블록 불일치: {{#{open_k}}}({open_l}줄)가 {{/{kind}}}로 닫혔습니다."
                        ),
                    )),
                    None => diags.push(Diagnostic::new(
                        "SYN022",
                        RuleCategory::Syntax,
                        Severity::Error,
                        path,
                        Span::new(line_no, 1),
                        format!("여는 블록 없이 {{/{kind}}}가 나타났습니다."),
                    )),
                }
            }
        }
    }
    if let Some((open_k, open_l)) = block_stack.last() {
        diags.push(Diagnostic::new(
            "SYN022",
            RuleCategory::Syntax,
            Severity::Error,
            path,
            Span::new(*open_l, 1),
            format!("Svelte 블록 {{#{open_k}}}({open_l}줄)가 닫히지 않았습니다."),
        ));
    }

    ParsedUnit {
        path: path.to_path_buf(),
        rel_path: rel_path.to_string(),
        lang: LanguageKind::Svelte,
        sha256,
        content: content.to_string(),
        imports,
        symbols,
        syntax_diagnostics: diags,
        ignore_markers: Vec::new(),
    }
}

fn extract_tag_body(content: &str, tag: &str) -> Option<String> {
    let open_pat = format!("<{tag}");
    let close_pat = format!("</{tag}>");
    let start = content.find(&open_pat)?;
    let gt = content[start..].find('>')? + start + 1;
    let end = content[gt..].find(&close_pat)? + gt;
    Some(content[gt..end].to_string())
}
