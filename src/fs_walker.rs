//! 순수 std 재귀 파일 탐색기 및 `.gitignore` 경량 필터

use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use crate::config::{CheckConfig, DEFAULT_IGNORE_DIRS, MAX_SOURCE_FILE_BYTES};
use crate::parsers::LanguageKind;

/// 탐색 대상 파일 메타데이터
#[derive(Debug, Clone)]
pub struct DiscoveredFile {
    pub path: PathBuf,
    pub rel_path: String,
    pub lang: LanguageKind,
    pub size: u64,
    pub mtime_sec: u64,
}

/// 루트 경로(파일 또는 디렉토리)에서 지원하는 11대 체커 + `.syn` 파일을 모두 수집
pub fn discover_files(root: &Path, cfg: &CheckConfig) -> Result<Vec<DiscoveredFile>, String> {
    if !root.exists() {
        return Err(format!("대상 경로를 찾을 수 없습니다: {}", root.display()));
    }

    let gitignore_patterns = load_gitignore_patterns(root);
    let mut out = Vec::new();

    if root.is_file() {
        if let Some(lang) = LanguageKind::from_path(root) {
            if is_lang_enabled(lang, cfg) {
                let (size, mtime_sec) = fs::metadata(root)
                    .map(|m| (m.len(), extract_mtime_sec(&m)))
                    .unwrap_or((0, 0));
                out.push(DiscoveredFile {
                    path: root.to_path_buf(),
                    rel_path: root
                        .file_name()
                        .map(|s| s.to_string_lossy().to_string())
                        .unwrap_or_else(|| root.display().to_string()),
                    lang,
                    size,
                    mtime_sec,
                });
            }
        }
        return Ok(out);
    }

    walk_dir_recursive(root, root, cfg, &gitignore_patterns, &mut out);
    out.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(out)
}

fn walk_dir_recursive(
    base: &Path,
    cur: &Path,
    cfg: &CheckConfig,
    gitignore: &[String],
    out: &mut Vec<DiscoveredFile>,
) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let file_name = entry.file_name().to_string_lossy().to_string();
        let rel = path
            .strip_prefix(base)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if let Ok(ft) = entry.file_type() {
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if is_dir_ignored(&file_name, &rel, cfg, gitignore) {
                    continue;
                }
                walk_dir_recursive(base, &path, cfg, gitignore, out);
                continue;
            }
            if ft.is_file() {
                if is_file_ignored(&file_name, &rel, cfg, gitignore) {
                    continue;
                }
                let Some(lang) = LanguageKind::from_path(&path) else {
                    continue;
                };
                if !is_lang_enabled(lang, cfg) {
                    continue;
                }
                let (size, mtime_sec) = entry
                    .metadata()
                    .map(|m| (m.len(), extract_mtime_sec(&m)))
                    .unwrap_or((0, 0));
                if lang != LanguageKind::NativeBinary && size > MAX_SOURCE_FILE_BYTES {
                    continue;
                }
                out.push(DiscoveredFile {
                    path,
                    rel_path: rel,
                    lang,
                    size,
                    mtime_sec,
                });
            }
        }
    }
}

fn extract_mtime_sec(meta: &fs::Metadata) -> u64 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_lang_enabled(lang: LanguageKind, cfg: &CheckConfig) -> bool {
    if cfg.enabled_languages.is_empty() {
        return true;
    }
    cfg.enabled_languages
        .iter()
        .any(|l| lang.matches_filter(l))
}

fn load_gitignore_patterns(root: &Path) -> Vec<String> {
    let path = root.join(".gitignore");
    let Ok(text) = fs::read_to_string(path) else {
        return Vec::new();
    };
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(|l| l.trim_end_matches('/').to_string())
        .collect()
}

fn is_dir_ignored(name: &str, rel: &str, cfg: &CheckConfig, gitignore: &[String]) -> bool {
    if DEFAULT_IGNORE_DIRS.contains(&name) {
        return true;
    }
    matches_any_pattern(name, rel, &cfg.extra_ignores) || matches_any_pattern(name, rel, gitignore)
}

fn is_file_ignored(name: &str, rel: &str, cfg: &CheckConfig, gitignore: &[String]) -> bool {
    matches_any_pattern(name, rel, &cfg.extra_ignores) || matches_any_pattern(name, rel, gitignore)
}

fn matches_any_pattern(name: &str, rel: &str, patterns: &[String]) -> bool {
    for pat in patterns {
        let p = pat.trim_start_matches("./");
        if p.is_empty() {
            continue;
        }
        if let Some(ext) = p.strip_prefix("*.") {
            if name.ends_with(&format!(".{ext}")) {
                return true;
            }
        } else if name == p || rel == p || rel.starts_with(&format!("{p}/")) {
            return true;
        }
    }
    false
}
