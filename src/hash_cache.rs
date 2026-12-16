//! 순수 Rust SHA-256 해시 및 증분 검증 캐시 (외부 크레이트 0개)

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::{RuleCategory, CACHE_FILE_NAME, STATE_DIR_NAME};
use crate::diagnostic::{Diagnostic, Severity, Span};

/// `synapse-core` FIPS 180-4 SHA-256 위임 (중복 제거 · 외부 크레이트 0개)
pub use synapse_core::sha256::sha256_hex;

/// 캐시된 파일별 진단·의존성 기록 (mtime + size 1차 메타데이터 Fast Path 및 역의존 blast_radius 지원)
#[derive(Debug, Clone)]
pub struct CachedFileEntry {
    pub sha256: String,
    pub size: u64,
    pub mtime_sec: u64,
    pub diagnostics: Vec<Diagnostic>,
    pub deps: Vec<String>,
}

/// 증분 검증 캐시 저장소
#[derive(Debug, Default)]
pub struct IncrementalCache {
    pub config_fingerprint: String,
    pub entries: HashMap<String, CachedFileEntry>,
}

impl IncrementalCache {
    pub fn load(root: &Path) -> Self {
        let path = root.join(STATE_DIR_NAME).join(CACHE_FILE_NAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let mut config_fingerprint = String::new();
        let mut entries: HashMap<String, CachedFileEntry> = HashMap::new();
        for line in text.lines() {
            if let Some(fp) = line.strip_prefix("M\t") {
                config_fingerprint = fp.to_string();
            } else if line.starts_with("F\t") {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 3 {
                    let size = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    let mtime_sec = parts.get(4).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                    entries.insert(
                        parts[1].to_string(),
                        CachedFileEntry {
                            sha256: parts[2].to_string(),
                            size,
                            mtime_sec,
                            diagnostics: Vec::new(),
                            deps: Vec::new(),
                        },
                    );
                }
            } else if line.starts_with("E\t") {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 3 {
                    if let Some(entry) = entries.get_mut(parts[1]) {
                        entry.deps.push(parts[2].to_string());
                    }
                }
            } else if line.starts_with("D\t") {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 8 {
                    if let Some(entry) = entries.get_mut(parts[1]) {
                        let cat = RuleCategory::from_name(parts[3]).unwrap_or(RuleCategory::Syntax);
                        let sev = match parts[4] {
                            "error" => Severity::Error,
                            "warning" => Severity::Warning,
                            _ => Severity::Info,
                        };
                        let line_no = parts[5].parse::<usize>().unwrap_or(1);
                        let col_no = parts[6].parse::<usize>().unwrap_or(1);
                        let msg = parts[7].replace("\\t", "\t").replace("\\n", "\n");
                        entry.diagnostics.push(Diagnostic::new(
                            parts[2],
                            cat,
                            sev,
                            root.join(parts[1]),
                            Span::new(line_no, col_no),
                            msg,
                        ));
                    }
                }
            }
        }
        Self {
            config_fingerprint,
            entries,
        }
    }

    pub fn save(&self, root: &Path) -> Result<(), String> {
        let dir = root.join(STATE_DIR_NAME);
        fs::create_dir_all(&dir).map_err(|e| format!("캐시 디렉토리 생성 실패: {e}"))?;
        let path = dir.join(CACHE_FILE_NAME);
        let mut buf = String::with_capacity(self.entries.len() * 96 + 64);
        buf.push_str(&format!("M\t{}\n", self.config_fingerprint));
        for (file_key, entry) in &self.entries {
            buf.push_str("F\t");
            buf.push_str(file_key);
            buf.push('\t');
            buf.push_str(&entry.sha256);
            buf.push('\t');
            buf.push_str(&entry.size.to_string());
            buf.push('\t');
            buf.push_str(&entry.mtime_sec.to_string());
            buf.push('\n');
            for d in &entry.diagnostics {
                let safe_msg = d.message.replace('\t', "\\t").replace('\n', "\\n");
                buf.push_str("D\t");
                buf.push_str(file_key);
                buf.push('\t');
                buf.push_str(&d.rule_id);
                buf.push('\t');
                buf.push_str(d.category.as_str());
                buf.push('\t');
                buf.push_str(d.severity.as_str());
                buf.push('\t');
                buf.push_str(&d.span.line.to_string());
                buf.push('\t');
                buf.push_str(&d.span.col.to_string());
                buf.push('\t');
                buf.push_str(&safe_msg);
                buf.push('\n');
            }
            for dep in &entry.deps {
                buf.push_str("E\t");
                buf.push_str(file_key);
                buf.push('\t');
                buf.push_str(dep);
                buf.push('\n');
            }
        }
        fs::write(&path, buf).map_err(|e| format!("캐시 파일 저장 실패: {e}"))
    }

    /// 캐시된 import 간선으로 변경 파일 집합의 역의존 영향 반경(`blast_radius`) 계산
    pub fn expand_blast_radius(&self, changed_rel_paths: &[String]) -> std::collections::HashSet<String> {
        let mut rev: HashMap<&str, Vec<&str>> = HashMap::new();
        for (src, entry) in &self.entries {
            for target in &entry.deps {
                rev.entry(target.as_str()).or_default().push(src.as_str());
            }
        }
        let mut visited: std::collections::HashSet<String> =
            changed_rel_paths.iter().cloned().collect();
        let mut queue: std::collections::VecDeque<String> =
            changed_rel_paths.iter().cloned().collect();
        while let Some(cur) = queue.pop_front() {
            if let Some(importers) = rev.get(cur.as_str()) {
                for &imp in importers {
                    if visited.insert(imp.to_string()) {
                        queue.push_back(imp.to_string());
                    }
                }
            }
        }
        visited
    }
}
