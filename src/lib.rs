//! Synapse Check (`synapse_check`) 공개 라이브러리 크레이트 API
//! - 외부 크레이트 0개 (100% 순수 Rust `std`)
//! - 11대 체커 (Rust, Svelte 5, TS/JS, Java, C/C++, C#, Go, Python, Schema, Native PE/ELF, NSIS) + `.syn`
//! - 3-Tier 심층 컴파일러 검증 (TS `.d.ts`·제네릭 타입추론 + Rust NLL Borrow Checker & Trait Solver)
//! - Tier 4 시계열 텔레메트리 & 자기 개선(EMA Fail-Fast, Z-Score 드리프트 탐지, 오탐 보정)

pub mod adaptive;
pub mod cli;
pub mod config;
pub mod diagnostic;
pub mod fs_walker;
pub mod graph;
pub mod hash_cache;
pub mod parsers;
pub mod pool;
pub mod reporter;
pub mod rules;
pub mod semantic;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub use adaptive::{
    analyze_trend, calibrate_learned_rules, compute_hotspots, CalibrationProposal, HotspotEntry,
    TelemetryRecord, TimeSeriesStore, TrendReport,
};
pub use config::{CheckConfig, RuleCategory, TierLevel};
pub use diagnostic::{Diagnostic, Severity, Span};
pub use parsers::{LanguageKind, ParsedUnit};
pub use reporter::{format_report, OutputFormat};
pub use semantic::SemanticSummary;

/// 전체 검증 실행 결과 리포트
#[derive(Debug, Clone)]
pub struct CheckReport {
    pub root: PathBuf,
    pub total_files: usize,
    pub cached_files: usize,
    pub duration_ms: u64,
    pub diagnostics: Vec<Diagnostic>,
    pub semantic: SemanticSummary,
    pub trend: TrendReport,
}

impl CheckReport {
    pub fn error_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count()
    }

    pub fn warning_count(&self) -> usize {
        self.diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count()
    }

    pub fn has_errors(&self) -> bool {
        self.error_count() > 0
    }

    pub fn format_summary(&self) -> String {
        format_report(self, OutputFormat::Terminal, false)
    }
}

/// Synapse Check 메인 엔진 (라이브러리/CLI 공용)
pub struct CheckEngine {
    pub config: CheckConfig,
}

impl CheckEngine {
    pub fn new(config: CheckConfig) -> Self {
        Self { config }
    }

    /// 지정 경로(파일 또는 프로젝트 디렉토리)에 대해 전체 7단계 파이프라인 실행
    pub fn run_path(&self, target: impl AsRef<Path>) -> Result<CheckReport, String> {
        let t0 = Instant::now();
        let target_path = target.as_ref();
        let state_root = if target_path.is_file() {
            target_path.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
        } else {
            target_path.to_path_buf()
        };

        // Stage 1~2: 파일 탐색 & 시계열 기반 EMA Fail-Fast 우선순위 정렬
        let mut files = fs_walker::discover_files(target_path, &self.config)?;
        let mut ts_store = TimeSeriesStore::load(&state_root);
        adaptive::prioritize_files_by_risk(&mut files, &ts_store.records);

        let total_files = files.len();
        let cfg_fp = config_cache_fingerprint(&self.config);
        let prev_cache = if self.config.use_cache {
            hash_cache::IncrementalCache::load(&state_root)
        } else {
            hash_cache::IncrementalCache::default()
        };
        let cache_config_matches =
            self.config.use_cache && !self.config.rebuild_index && prev_cache.config_fingerprint == cfg_fp;

        // 0-Read Metadata Fast Path: 파일별 (size, mtime_sec) 일치 여부 분류
        let mut meta_hit_flags: Vec<bool> = vec![false; total_files];
        let mut meta_hit_count = 0usize;
        if cache_config_matches && total_files > 0 {
            for (idx, f) in files.iter().enumerate() {
                if prev_cache.entries.get(&f.rel_path).is_some_and(|e| {
                    e.mtime_sec > 0 && e.size == f.size && e.mtime_sec == f.mtime_sec
                }) {
                    meta_hit_flags[idx] = true;
                    meta_hit_count += 1;
                }
            }
        }
        let meta_all_hit = cache_config_matches
            && total_files > 0
            && meta_hit_count == total_files
            && prev_cache.entries.len() == total_files;

        // 부분 증분 0-Read Fast Path: 동일 파일 집합에서 일부(<=25%)만 수정된 경우 미변경 파일 I/O·파싱 완전 스킵
        let partial_incremental = !meta_all_hit
            && cache_config_matches
            && total_files >= 8
            && prev_cache.entries.len() == total_files
            && meta_hit_count > 0
            && (total_files - meta_hit_count) * 4 <= total_files;

        let (cached_files, all_cache_hit, loaded_items): (usize, bool, Vec<(usize, Vec<u8>, String)>) =
            if meta_all_hit {
                (total_files, true, Vec::new())
            } else if partial_incremental {
                let dirty_indices: Vec<usize> = (0..total_files)
                    .filter(|&i| !meta_hit_flags[i])
                    .collect();
                let hashed_dirty: Vec<Result<(usize, Vec<u8>, String, bool), String>> =
                    pool::parallel_map(&dirty_indices, self.config.threads, |&idx| {
                        let f = &files[idx];
                        let bytes = read_file_capped(&f.path, f.lang)?;
                        let hash = hash_cache::sha256_hex(&bytes);
                        let cache_hit = prev_cache
                            .entries
                            .get(&f.rel_path)
                            .is_some_and(|e| e.sha256 == hash);
                        Ok((idx, bytes, hash, cache_hit))
                    });
                let mut c_hit = meta_hit_count;
                let mut items = Vec::with_capacity(dirty_indices.len());
                let mut confirmed_changed_rels: Vec<String> = Vec::new();
                for item in hashed_dirty {
                    if let Ok((idx, bytes, hash, hit)) = item {
                        if hit {
                            c_hit += 1;
                            meta_hit_flags[idx] = true;
                        } else {
                            confirmed_changed_rels.push(files[idx].rel_path.clone());
                            items.push((idx, bytes, hash));
                        }
                    }
                }
                // 역의존 영향 반경(`blast_radius`) 전파: 변경 파일을 import하는 역의존 파일도 함께 정밀 재검증
                if !confirmed_changed_rels.is_empty() {
                    let affected = prev_cache.expand_blast_radius(&confirmed_changed_rels);
                    let mut extra_indices: Vec<usize> = Vec::new();
                    for (idx, f) in files.iter().enumerate() {
                        if meta_hit_flags[idx] && affected.contains(&f.rel_path) {
                            meta_hit_flags[idx] = false;
                            c_hit = c_hit.saturating_sub(1);
                            extra_indices.push(idx);
                        }
                    }
                    if !extra_indices.is_empty() {
                        let extra_loaded: Vec<Result<(usize, Vec<u8>, String), String>> =
                            pool::parallel_map(&extra_indices, self.config.threads, |&idx| {
                                let f = &files[idx];
                                let bytes = read_file_capped(&f.path, f.lang)?;
                                let hash = prev_cache
                                    .entries
                                    .get(&f.rel_path)
                                    .map(|e| e.sha256.clone())
                                    .unwrap_or_else(|| hash_cache::sha256_hex(&bytes));
                                Ok((idx, bytes, hash))
                            });
                        for res in extra_loaded.into_iter().flatten() {
                            items.push(res);
                        }
                    }
                }
                let all_hit = items.is_empty();
                (c_hit, all_hit, items)
            } else {
                // Stage 2: 병렬 파일 읽기 + (캐시 활성 시에만) Zero-Copy SHA-256 해시 계산
                let need_hash = self.config.use_cache;
                let hashed_files: Vec<Result<(usize, Vec<u8>, String, bool), String>> =
                    pool::parallel_map(&files, self.config.threads, |f| {
                        let bytes = read_file_capped(&f.path, f.lang)?;
                        let hash = if need_hash {
                            hash_cache::sha256_hex(&bytes)
                        } else {
                            String::new()
                        };
                        let cache_hit = cache_config_matches
                            && prev_cache
                                .entries
                                .get(&f.rel_path)
                                .is_some_and(|e| e.sha256 == hash);
                        Ok((0, bytes, hash, cache_hit))
                    });

                let mut c_hit = 0usize;
                let mut items: Vec<(usize, Vec<u8>, String)> = Vec::with_capacity(total_files);
                for (idx, item) in hashed_files.into_iter().enumerate() {
                    if let Ok((_, bytes, hash, hit)) = item {
                        if hit {
                            c_hit += 1;
                        }
                        items.push((idx, bytes, hash));
                    }
                }
                let all_hit = cache_config_matches
                    && total_files > 0
                    && c_hit == total_files
                    && prev_cache.entries.len() == total_files;
                (c_hit, all_hit, items)
            };

        let (mut diagnostics, semantic_summary, units_opt) = if all_cache_hit {
            let mut cached_diags = Vec::new();
            for f in &files {
                if let Some(entry) = prev_cache.entries.get(&f.rel_path) {
                    cached_diags.extend(entry.diagnostics.iter().cloned());
                }
            }
            (cached_diags, SemanticSummary::default(), None)
        } else {
            // Stage 3: 순수 std 병렬 스레드 풀로 변경 대상 파일 파싱
            let units: Vec<ParsedUnit> =
                pool::parallel_map(&loaded_items, self.config.threads, |(idx, bytes, hash)| {
                    let f = &files[*idx];
                    parsers::parse_file(&f.path, &f.rel_path, f.lang, bytes, hash.clone())
                });

            // Stage 4: 파일 간 의존성 DAG 구축 (깨진 Import · 순환 참조)
            let dep_graph = graph::DependencyGraph::build(&state_root, &units);

            // Stage 5A: Tier 1 규칙 병렬 실행 (구문 · 보안 · 위생 · 의존성 · 크로스-언어 계약)
            let mut diags = rules::run_tier1_rules(&units, &dep_graph, &self.config);

            // Fail-Fast 옵션이 켜져 있고 Tier 1에서 이미 치명적 오류가 발견되면 즉시 반환
            let sem_summary = if self.config.fail_fast
                && diags.iter().any(|d| d.severity == Severity::Error)
            {
                SemanticSummary::default()
            } else {
                // Stage 5B: Tier 2~3 심층 시맨틱 (TS .d.ts·제네릭 타입추론, Rust NLL Borrow Checker & Trait Solver)
                let (mut sem_diags, summary) =
                    semantic::run_deep_semantic(&state_root, &units, &self.config);
                diags.append(&mut sem_diags);
                summary
            };

            // 부분 증분 모드에서는 미변경(0-Read) 파일의 캐시 진단을 병합
            if partial_incremental {
                for (idx, f) in files.iter().enumerate() {
                    if meta_hit_flags[idx] {
                        if let Some(entry) = prev_cache.entries.get(&f.rel_path) {
                            diags.extend(entry.diagnostics.iter().cloned());
                        }
                    }
                }
            }

            // `--strict` 모드에서는 Warning을 Error로 승격
            if self.config.strict {
                for d in &mut diags {
                    if d.severity == Severity::Warning {
                        d.severity = Severity::Error;
                    }
                }
            }
            (diags, sem_summary, Some((units, dep_graph.edges)))
        };

        diagnostics.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| a.file.cmp(&b.file))
                .then_with(|| a.span.line.cmp(&b.span.line))
        });

        let duration_ms = t0.elapsed().as_millis() as u64;

        // Stage 6: 증분 캐시 갱신 (All-Hit 시 디스크 쓰기 완전 생략, 부분 증분 시 기존 캐시 + 변경분 병합)
        if self.config.use_cache && !all_cache_hit {
            if let Some((ref units, ref edges_map)) = units_opt {
                let mut next_cache = hash_cache::IncrementalCache {
                    config_fingerprint: cfg_fp,
                    entries: HashMap::with_capacity(total_files),
                };
                if partial_incremental {
                    for (idx, f) in files.iter().enumerate() {
                        if meta_hit_flags[idx] {
                            if let Some(entry) = prev_cache.entries.get(&f.rel_path) {
                                next_cache.entries.insert(f.rel_path.clone(), entry.clone());
                            }
                        }
                    }
                }
                let mut by_file: HashMap<String, Vec<Diagnostic>> = HashMap::new();
                for d in &diagnostics {
                    let rel = d
                        .file
                        .strip_prefix(&state_root)
                        .unwrap_or(&d.file)
                        .to_string_lossy()
                        .replace('\\', "/");
                    by_file.entry(rel).or_default().push(d.clone());
                }
                let meta_map: HashMap<&str, (u64, u64)> = files
                    .iter()
                    .map(|f| (f.rel_path.as_str(), (f.size, f.mtime_sec)))
                    .collect();
                for u in units {
                    let (size, mtime_sec) = meta_map
                        .get(u.rel_path.as_str())
                        .copied()
                        .unwrap_or((0, 0));
                    next_cache.entries.insert(
                        u.rel_path.clone(),
                        hash_cache::CachedFileEntry {
                            sha256: u.sha256.clone(),
                            size,
                            mtime_sec,
                            diagnostics: by_file.remove(&u.rel_path).unwrap_or_default(),
                            deps: edges_map.get(&u.rel_path).cloned().unwrap_or_default(),
                        },
                    );
                }
                let _ = next_cache.save(&state_root);
            }
        }

        // Tier 4: 시계열 텔레메트리 기록 & 추세/드리프트 이상 탐지
        let failing_files: Vec<String> = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .map(|d| {
                d.file
                    .strip_prefix(&state_root)
                    .unwrap_or(&d.file)
                    .to_string_lossy()
                    .replace('\\', "/")
            })
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        let ignored_rules: Vec<String> = units_opt
            .as_ref()
            .map(|(units, _)| {
                units
                    .iter()
                    .flat_map(|u| u.ignore_markers.iter().map(|(_, r)| r.clone()))
                    .collect()
            })
            .unwrap_or_default();

        let err_cnt = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Error)
            .count();
        let warn_cnt = diagnostics
            .iter()
            .filter(|d| d.severity == Severity::Warning)
            .count();

        let rec = TelemetryRecord {
            timestamp_sec: TelemetryRecord::now_unix_sec(),
            total_files,
            cached_files,
            error_count: err_cnt,
            warning_count: warn_cnt,
            duration_ms,
            failing_files,
            ignored_rules,
        };
        if self.config.record_telemetry {
            let _ = TimeSeriesStore::append(&state_root, &rec);
            ts_store.records.push(rec);
        }
        let trend = adaptive::analyze_trend(&ts_store.records);

        Ok(CheckReport {
            root: state_root,
            total_files,
            cached_files,
            duration_ms,
            diagnostics,
            semantic: semantic_summary,
            trend,
        })
    }
}

fn config_cache_fingerprint(cfg: &CheckConfig) -> String {
    let mut cats: Vec<&str> = cfg.enabled_categories.iter().map(|c| c.as_str()).collect();
    cats.sort_unstable();
    let mut langs = cfg.enabled_languages.clone();
    langs.sort();
    let mut muted = cfg.muted_warn_rules.clone();
    muted.sort();
    format!(
        "t={}|s={}|ff={}|c={}|l={}|m={}",
        cfg.tier as u8,
        cfg.strict as u8,
        cfg.fail_fast as u8,
        cats.join(","),
        langs.join(","),
        muted.join(","),
    )
}

fn read_file_capped(path: &Path, lang: LanguageKind) -> Result<Vec<u8>, String> {
    if lang == LanguageKind::NativeBinary {
        use std::io::Read;
        let mut f = fs::File::open(path).map_err(|e| format!("바이너리 열기 실패: {e}"))?;
        let mut buf = vec![0u8; config::MAX_BINARY_HEADER_BYTES];
        let n = f.read(&mut buf).map_err(|e| format!("바이너리 읽기 실패: {e}"))?;
        buf.truncate(n);
        return Ok(buf);
    }
    fs::read(path).map_err(|e| format!("파일 읽기 실패 ({}): {e}", path.display()))
}
