//! Tier 2: `node_modules` `.d.ts` 영구 심볼 인덱서 (lockfile 해시 기반 2회차 0ms 캐시 적중)

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::{
    DTS_INDEX_FILE_NAME, MAX_DTS_FILES_PER_PACKAGE, MAX_TOTAL_DTS_FILES, STATE_DIR_NAME,
};
use crate::hash_cache::sha256_hex;
use crate::parsers::clike::{extract_first_quoted, take_ident};
use crate::pool;

/// 외부 패키지별 `.d.ts` 공개 심볼 인덱스
#[derive(Debug, Default, Clone)]
pub struct DtsSymbolIndex {
    pub lock_hash: String,
    pub package_count: usize,
    /// `package_name -> HashSet<exported_symbol_name>`
    pub package_exports: HashMap<String, HashSet<String>>,
}

impl DtsSymbolIndex {
    pub fn total_symbols(&self) -> usize {
        self.package_exports.values().map(|s| s.len()).sum()
    }

    pub fn has_package(&self, pkg: &str) -> bool {
        self.package_exports.contains_key(pkg)
    }

    pub fn has_export(&self, pkg: &str, sym: &str) -> bool {
        self.package_exports
            .get(pkg)
            .is_some_and(|set| set.contains(sym) || set.contains("*"))
    }
}

/// 캐시된 `.synapse-check/dts.idx`가 최신 lockfile 해시와 일치하면 0ms 로드, 아니면 병렬 인덱싱 후 저장
pub fn load_or_build_dts_index(
    root: &Path,
    force_rebuild: bool,
    threads: usize,
) -> (DtsSymbolIndex, bool) {
    let nm_dir = find_node_modules(root);
    let Some(nm_path) = nm_dir else {
        return (DtsSymbolIndex::default(), false);
    };

    let lock_hash = compute_lock_fingerprint(root, &nm_path);
    let idx_path = root.join(STATE_DIR_NAME).join(DTS_INDEX_FILE_NAME);

    if !force_rebuild {
        if let Some(cached) = load_index_file(&idx_path, &lock_hash) {
            return (cached, true);
        }
    }

    let direct_deps = load_direct_package_deps(root, &nm_path);
    let built = build_dts_index(&nm_path, lock_hash, &direct_deps, threads);
    let _ = save_index_file(&idx_path, &built);
    (built, false)
}

/// `package.json`에 선언된 직접 의존성 패키지 목록 추출 (전이 의존성 수백 개 불필요 스캔 방지)
fn load_direct_package_deps(root: &Path, nm_path: &Path) -> HashSet<String> {
    let mut deps = HashSet::new();
    let pkg_json = nm_path
        .parent()
        .unwrap_or(root)
        .join("package.json");
    let Ok(text) = fs::read_to_string(pkg_json) else {
        return deps;
    };
    let mut in_deps_block = false;
    let mut depth = 0i32;
    for raw in text.lines() {
        let line = raw.trim();
        if !in_deps_block {
            if line.starts_with("\"dependencies\"")
                || line.starts_with("\"devDependencies\"")
                || line.starts_with("\"peerDependencies\"")
                || line.starts_with("\"optionalDependencies\"")
            {
                if line.contains('{') {
                    in_deps_block = true;
                    depth = 1;
                }
            }
            continue;
        }
        for b in line.bytes() {
            if b == b'{' {
                depth += 1;
            } else if b == b'}' {
                depth -= 1;
            }
        }
        if depth <= 0 {
            in_deps_block = false;
            continue;
        }
        if let Some(name) = extract_first_quoted(line) {
            if line.contains(':') && !name.is_empty() {
                deps.insert(name);
            }
        }
    }
    deps
}

fn find_node_modules(root: &Path) -> Option<PathBuf> {
    let direct = root.join("node_modules");
    if direct.is_dir() {
        return Some(direct);
    }
    if let Some(parent) = root.parent() {
        let p_nm = parent.join("node_modules");
        if p_nm.is_dir() {
            return Some(p_nm);
        }
    }
    None
}

fn compute_lock_fingerprint(root: &Path, nm_path: &Path) -> String {
    for candidate in [
        root.join("bun.lock"),
        root.join("package-lock.json"),
        root.join("package.json"),
        nm_path.parent().unwrap_or(root).join("bun.lock"),
    ] {
        if let Ok(bytes) = fs::read(&candidate) {
            return sha256_hex(&bytes);
        }
    }
    sha256_hex(nm_path.to_string_lossy().as_bytes())
}

fn build_dts_index(
    nm_path: &Path,
    lock_hash: String,
    direct_deps: &HashSet<String>,
    threads: usize,
) -> DtsSymbolIndex {
    let mut index = DtsSymbolIndex {
        lock_hash,
        package_count: 0,
        package_exports: HashMap::new(),
    };
    let Ok(entries) = fs::read_dir(nm_path) else {
        return index;
    };

    let mut pkg_dirs: Vec<(String, PathBuf)> = Vec::new();
    let filter_by_deps = !direct_deps.is_empty();

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if !path.is_dir() {
            continue;
        }
        if name.starts_with('@') {
            if let Ok(scoped) = fs::read_dir(&path) {
                for sub in scoped.flatten() {
                    if sub.path().is_dir() {
                        let sub_name = sub.file_name().to_string_lossy().to_string();
                        let full = format!("{name}/{sub_name}");
                        let is_types = name == "@types";
                        if !filter_by_deps
                            || direct_deps.contains(&full)
                            || (is_types && direct_deps.contains(&sub_name))
                        {
                            pkg_dirs.push((full, sub.path()));
                        }
                    }
                }
            }
        } else if !filter_by_deps || direct_deps.contains(&name) {
            pkg_dirs.push((name, path));
        }
    }

    // 패키지 수 상한 보호 (최대 MAX_TOTAL_DTS_FILES / 4개 패키지)
    let max_pkgs = (MAX_TOTAL_DTS_FILES / 4).max(64);
    if pkg_dirs.len() > max_pkgs {
        pkg_dirs.truncate(max_pkgs);
    }

    // 멀티스레드 병렬 `.d.ts` 스캔 및 심볼 추출
    let per_pkg: Vec<(String, Option<String>, HashSet<String>)> =
        pool::parallel_map(&pkg_dirs, threads, |(pkg_name, pkg_dir)| {
            let mut exports = HashSet::new();
            let mut dts_files = Vec::new();
            collect_dts_files(pkg_dir, &mut dts_files, MAX_DTS_FILES_PER_PACKAGE, 0);
            let alias = pkg_name.strip_prefix("@types/").map(|s| s.to_string());
            for dts in dts_files {
                if let Ok(text) = fs::read_to_string(&dts) {
                    extract_dts_exports(&text, &mut exports);
                }
            }
            (pkg_name.clone(), alias, exports)
        });

    for (pkg_name, alias, exports) in per_pkg {
        if !exports.is_empty() {
            index.package_count += 1;
            if let Some(a) = alias {
                index
                    .package_exports
                    .entry(a)
                    .or_default()
                    .extend(exports.iter().cloned());
            }
            index
                .package_exports
                .entry(pkg_name)
                .or_default()
                .extend(exports);
        }
    }

    index
}

fn collect_dts_files(dir: &Path, out: &mut Vec<PathBuf>, limit: usize, depth: usize) {
    if out.len() >= limit || depth > 6 {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if out.len() >= limit {
            break;
        }
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if name == "node_modules" || name.starts_with('.') {
                continue;
            }
            collect_dts_files(&p, out, limit, depth + 1);
        } else if ft.is_file() && (name.ends_with(".d.ts") || name.ends_with(".d.mts")) {
            out.push(p);
        }
    }
}

fn extract_dts_exports(text: &str, out: &mut HashSet<String>) {
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with('*') {
            continue;
        }
        if line.starts_with("export * from ") {
            out.insert("*".to_string());
            continue;
        }
        if let Some(rest) = line.strip_prefix("export ") {
            let rest = rest.strip_prefix("declare ").unwrap_or(rest);
            let rest = rest.strip_prefix("default ").unwrap_or(rest);
            let rest = rest.strip_prefix("abstract ").unwrap_or(rest);
            for kw in [
                "function ",
                "class ",
                "interface ",
                "type ",
                "const ",
                "let ",
                "var ",
                "enum ",
                "namespace ",
            ] {
                if let Some(after) = rest.strip_prefix(kw) {
                    if let Some(name) = take_ident(after) {
                        out.insert(name);
                    }
                    break;
                }
            }
            if let Some(open) = rest.find('{') {
                if let Some(close) = rest[open + 1..].find('}') {
                    for part in rest[open + 1..open + 1 + close].split(',') {
                        let sym = part
                            .split(" as ")
                            .last()
                            .unwrap_or(part)
                            .trim()
                            .strip_prefix("type ")
                            .unwrap_or_else(|| part.split(" as ").last().unwrap_or(part).trim());
                        if let Some(name) = take_ident(sym) {
                            out.insert(name);
                        }
                    }
                }
            }
        } else if line.starts_with("declare module ") {
            if let Some(m) = extract_first_quoted(line) {
                out.insert(m);
            }
        }
    }
}

fn load_index_file(path: &Path, expected_hash: &str) -> Option<DtsSymbolIndex> {
    let text = fs::read_to_string(path).ok()?;
    let mut lines = text.lines();
    let header = lines.next()?;
    let parts: Vec<&str> = header.split('\t').collect();
    if parts.len() < 3 || parts[0] != "DTSIDX1" || parts[1] != expected_hash {
        return None;
    }
    let package_count = parts[2].parse::<usize>().ok()?;
    let mut package_exports: HashMap<String, HashSet<String>> = HashMap::new();
    for line in lines {
        if let Some((pkg, syms)) = line.split_once('\t') {
            let set: HashSet<String> = syms
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            package_exports.insert(pkg.to_string(), set);
        }
    }
    Some(DtsSymbolIndex {
        lock_hash: expected_hash.to_string(),
        package_count,
        package_exports,
    })
}

fn save_index_file(path: &Path, idx: &DtsSymbolIndex) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("인덱스 디렉토리 생성 실패: {e}"))?;
    }
    let mut out = format!("DTSIDX1\t{}\t{}\n", idx.lock_hash, idx.package_count);
    for (pkg, syms) in &idx.package_exports {
        let mut sorted: Vec<&str> = syms.iter().map(|s| s.as_str()).collect();
        sorted.sort_unstable();
        out.push_str(pkg);
        out.push('\t');
        out.push_str(&sorted.join(","));
        out.push('\n');
    }
    fs::write(path, out).map_err(|e| format!("DTS 인덱스 저장 실패: {e}"))
}
