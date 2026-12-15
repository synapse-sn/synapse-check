//! 파일 간 의존성 DAG 구축, 깨진 상대 경로 Import 검출, DFS 순환 의존성 탐지 및 영향 반경 계산

use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

use crate::config::RuleCategory;
use crate::diagnostic::{Diagnostic, Severity};
use crate::parsers::{LanguageKind, ParsedUnit};

/// 프로젝트 전체 의존성 그래프
#[derive(Debug, Default)]
pub struct DependencyGraph {
    /// `rel_path -> Vec<target_rel_path>`
    pub edges: HashMap<String, Vec<String>>,
    /// 역방향 엣지: `target_rel_path -> Vec<importer_rel_path>` (영향 반경 계산용)
    pub reverse_edges: HashMap<String, Vec<String>>,
    /// 깨진 상대 경로 Import 진단
    pub broken_import_diags: Vec<Diagnostic>,
    /// 순환 의존성(Circular Import) 진단
    pub cycle_diags: Vec<Diagnostic>,
}

impl DependencyGraph {
    pub fn build(root: &Path, units: &[ParsedUnit]) -> Self {
        let mut by_rel: HashMap<String, &ParsedUnit> = HashMap::new();
        for u in units {
            by_rel.insert(u.rel_path.clone(), u);
        }

        let mut edges: HashMap<String, Vec<String>> = HashMap::new();
        let mut reverse_edges: HashMap<String, Vec<String>> = HashMap::new();
        let mut broken_import_diags = Vec::new();

        for u in units {
            let parent_dir = u.path.parent().unwrap_or(root);
            for imp in &u.imports {
                if !imp.is_relative {
                    continue;
                }
                if let Some(resolved_path) = resolve_relative_import(parent_dir, &imp.specifier, u.lang) {
                    let target_rel = resolved_path
                        .strip_prefix(root)
                        .unwrap_or(&resolved_path)
                        .to_string_lossy()
                        .replace('\\', "/");
                    if by_rel.contains_key(&target_rel) {
                        edges.entry(u.rel_path.clone()).or_default().push(target_rel.clone());
                        reverse_edges
                            .entry(target_rel)
                            .or_default()
                            .push(u.rel_path.clone());
                    }
                } else {
                    // Rust `mod foo;`는 `foo.rs` 또는 `foo/mod.rs` 둘 다 확인하므로 위에서 못 찾은 경우만 오류
                    broken_import_diags.push(Diagnostic::new(
                        "IMP001",
                        RuleCategory::Import,
                        Severity::Error,
                        &u.path,
                        imp.span,
                        format!(
                            "상대 경로 참조 '{}'에 해당하는 파일을 찾을 수 없습니다.",
                            imp.specifier
                        ),
                    ));
                }
            }
        }

        // DFS 3-색 순환 의존성 탐지
        let cycle_diags = detect_cycles(&edges, &by_rel);

        Self {
            edges,
            reverse_edges,
            broken_import_diags,
            cycle_diags,
        }
    }

    /// 변경된 파일 집합으로부터 영향 받는 모든 상위 의존 파일(Blast Radius)을 BFS로 수집
    pub fn blast_radius(&self, changed_rels: &HashSet<String>) -> HashSet<String> {
        let mut visited: HashSet<String> = changed_rels.clone();
        let mut queue: VecDeque<String> = changed_rels.iter().cloned().collect();
        while let Some(cur) = queue.pop_front() {
            if let Some(parents) = self.reverse_edges.get(&cur) {
                for p in parents {
                    if visited.insert(p.clone()) {
                        queue.push_back(p.clone());
                    }
                }
            }
        }
        visited
    }
}

fn resolve_relative_import(base_dir: &Path, spec: &str, lang: LanguageKind) -> Option<PathBuf> {
    // Python 상대 import (`from .foo import bar` -> `./foo.py`)
    if lang == LanguageKind::Python {
        let dots = spec.chars().take_while(|c| *c == '.').count();
        let rest = &spec[dots..];
        let mut dir = base_dir.to_path_buf();
        for _ in 1..dots {
            if let Some(p) = dir.parent() {
                dir = p.to_path_buf();
            }
        }
        let sub = rest.replace('.', "/");
        if sub.is_empty() {
            let init = dir.join("__init__.py");
            return init.exists().then_some(init);
        }
        for cand in [dir.join(format!("{sub}.py")), dir.join(&sub).join("__init__.py")] {
            if cand.exists() {
                return Some(normalize_path(&cand));
            }
        }
        return None;
    }

    let raw = base_dir.join(spec);
    if raw.is_file() {
        return Some(normalize_path(&raw));
    }

    // Rust `mod foo;` -> `foo.rs` 또는 `foo/mod.rs`
    if lang == LanguageKind::Rust {
        let stem = spec.trim_start_matches("./").trim_end_matches(".rs");
        for cand in [
            base_dir.join(format!("{stem}.rs")),
            base_dir.join(stem).join("mod.rs"),
        ] {
            if cand.is_file() {
                return Some(normalize_path(&cand));
            }
        }
        return None;
    }

    // TS/JS/Svelte 확장자 및 index 파일 자동 해석
    let exts = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".svelte", ".json", ".d.ts"];
    for ext in exts {
        let with_ext = PathBuf::from(format!("{}{}", raw.display(), ext));
        if with_ext.is_file() {
            return Some(normalize_path(&with_ext));
        }
    }
    if raw.is_dir() {
        for idx in ["index.ts", "index.tsx", "index.js", "index.mjs", "index.d.ts"] {
            let cand = raw.join(idx);
            if cand.is_file() {
                return Some(normalize_path(&cand));
            }
        }
    }
    // `.js`로 임포트했지만 실제 파일은 `.ts`인 ESM TS 규칙 지원
    if let Some(stripped) = spec.strip_suffix(".js") {
        let ts_cand = base_dir.join(format!("{stripped}.ts"));
        if ts_cand.is_file() {
            return Some(normalize_path(&ts_cand));
        }
        let tsx_cand = base_dir.join(format!("{stripped}.tsx"));
        if tsx_cand.is_file() {
            return Some(normalize_path(&tsx_cand));
        }
    }
    None
}

fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn detect_cycles(
    edges: &HashMap<String, Vec<String>>,
    by_rel: &HashMap<String, &ParsedUnit>,
) -> Vec<Diagnostic> {
    let mut state: HashMap<&str, u8> = HashMap::new(); // 0=미방문, 1=방문중, 2=완료
    let mut path_stack: Vec<String> = Vec::new();
    let mut reported: HashSet<String> = HashSet::new();
    let mut diags = Vec::new();

    let mut nodes: Vec<&str> = edges.keys().map(|s| s.as_str()).collect();
    nodes.sort_unstable();

    for start in nodes {
        if state.get(start).copied().unwrap_or(0) != 0 {
            continue;
        }
        dfs_cycle(
            start,
            edges,
            by_rel,
            &mut state,
            &mut path_stack,
            &mut reported,
            &mut diags,
        );
    }
    diags
}

fn dfs_cycle<'a>(
    node: &'a str,
    edges: &'a HashMap<String, Vec<String>>,
    by_rel: &HashMap<String, &ParsedUnit>,
    state: &mut HashMap<&'a str, u8>,
    stack: &mut Vec<String>,
    reported: &mut HashSet<String>,
    diags: &mut Vec<Diagnostic>,
) {
    state.insert(node, 1);
    stack.push(node.to_string());

    if let Some(neighbors) = edges.get(node) {
        for next in neighbors {
            let st = state.get(next.as_str()).copied().unwrap_or(0);
            if st == 1 {
                if let Some(pos) = stack.iter().position(|s| s == next) {
                    let mut cycle: Vec<String> = stack[pos..].to_vec();
                    cycle.push(next.clone());
                    let key = cycle.join(" -> ");
                    if reported.insert(key.clone()) {
                        if let Some(unit) = by_rel.get(node) {
                            diags.push(Diagnostic::new(
                                "IMP002",
                                RuleCategory::Import,
                                Severity::Warning,
                                &unit.path,
                                crate::diagnostic::Span::new(1, 1),
                                format!("순환 의존성(Circular Import)이 감지되었습니다: {key}"),
                            ));
                        }
                    }
                }
            } else if st == 0 {
                dfs_cycle(next.as_str(), edges, by_rel, state, stack, reported, diags);
            }
        }
    }

    stack.pop();
    state.insert(node, 2);
}
