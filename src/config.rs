//! Synapse Check 전역 설정 상수 및 `.synapse-check.toml` 로더 (하드코딩 금지 원칙 준수)

use std::fs;
use std::path::{Path, PathBuf};

/// 캐시 및 시계열 텔레메트리 디렉토리 이름
pub const STATE_DIR_NAME: &str = ".synapse-check";
pub const CACHE_FILE_NAME: &str = "cache.v1.tsv";
pub const TELEMETRY_FILE_NAME: &str = "telemetry.tsdb";
pub const DTS_INDEX_FILE_NAME: &str = "dts.idx";
pub const CRATE_INDEX_FILE_NAME: &str = "crates.idx";
pub const LEARNED_RULES_FILE_NAME: &str = "learned_rules.toml";
pub const CONFIG_FILE_NAME: &str = ".synapse-check.toml";

/// 파일 크기 및 탐색 안전 상한
pub const MAX_SOURCE_FILE_BYTES: u64 = 4 * 1024 * 1024; // 4 MiB 초과 소스 파일은 스킵
pub const MAX_BINARY_HEADER_BYTES: usize = 4096; // PE/ELF/Mach-O 헤더 읽기 상한
pub const MAX_DTS_FILES_PER_PACKAGE: usize = 64; // 패키지당 .d.ts 인덱싱 상한
pub const MAX_TOTAL_DTS_FILES: usize = 2048; // 전체 node_modules .d.ts 인덱싱 상한
pub const MAX_CRATE_FILES_SCAN: usize = 512; // 크레이트 공개 API 스캔 상한

/// 시계열(Time-Series) 및 자기 개선(Adaptive) 하이퍼파라미터
pub const TELEMETRY_MAX_RECORDS: usize = 2000;
pub const EMA_ALPHA_NUM: u64 = 3; // EMA 평활 계수 alpha = 3 / 10 = 0.3
pub const EMA_ALPHA_DEN: u64 = 10;
pub const DRIFT_WINDOW_MIN_RUNS: usize = 4; // 이상 탐지 최소 누적 실행 수
pub const ANOMALY_ZSCORE_THRESHOLD_X100: i64 = 220; // 2.20 sigma 이상 시 속도/오류 급증 경보
pub const CO_FAILURE_MIN_SUPPORT: usize = 2; // 동시 실패 인과 관계 최소 관측 횟수
pub const SELF_CALIBRATE_MIN_IGNORES: usize = 3; // 오탐 자동 제안 최소 반복 횟수

/// 기본 제외 디렉토리 목록
pub const DEFAULT_IGNORE_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".synapse-check",
    ".synapse",
    ".synapse-vault",
    ".wrangler",
    ".cache",
    "cache",
    "node_modules",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".svelte-kit",
    "__pycache__",
    ".venv",
    "venv",
    "runs",
    "data",
    "datasets",
    "weights",
    "models",
    "checkpoints",
    "artifacts",
    "coverage",
    "logs",
    "tmp",
    "temp",
    "vendor",
    "third_party",
    "OptiScaler",
];

/// 검증 티어 수준
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TierLevel {
    /// Tier 1: 초고속 11대 언어·시스템 구문·보안·위생·순환 Import 게이트
    Tier1Fast = 1,
    /// Tier 2: Tier 1 + 전역 심볼 그래프 & .d.ts/크레이트 인덱스
    Tier2Index = 2,
    /// Tier 3: Tier 2 + TS/Svelte 심층 타입추론 & Rust NLL 소유권/트레이트 해석
    Tier3Deep = 3,
}

/// 검증 규칙 카테고리 (착탈식 필터링 지원)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuleCategory {
    Syntax,
    Import,
    Security,
    Hygiene,
    Contract,
    Semantic,
    System,
}

impl RuleCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            RuleCategory::Syntax => "syntax",
            RuleCategory::Import => "import",
            RuleCategory::Security => "security",
            RuleCategory::Hygiene => "hygiene",
            RuleCategory::Contract => "contract",
            RuleCategory::Semantic => "semantic",
            RuleCategory::System => "system",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "syntax" => Some(RuleCategory::Syntax),
            "import" | "imports" => Some(RuleCategory::Import),
            "security" | "sec" => Some(RuleCategory::Security),
            "hygiene" | "lint" => Some(RuleCategory::Hygiene),
            "contract" | "contracts" => Some(RuleCategory::Contract),
            "semantic" | "type" | "types" | "borrow" => Some(RuleCategory::Semantic),
            "system" | "schema" | "binary" | "nsis" => Some(RuleCategory::System),
            _ => None,
        }
    }

    pub fn all() -> Vec<Self> {
        vec![
            RuleCategory::Syntax,
            RuleCategory::Import,
            RuleCategory::Security,
            RuleCategory::Hygiene,
            RuleCategory::Contract,
            RuleCategory::Semantic,
            RuleCategory::System,
        ]
    }
}

/// 엔진 전역 실행 설정
#[derive(Debug, Clone)]
pub struct CheckConfig {
    pub tier: TierLevel,
    pub strict: bool,
    pub use_cache: bool,
    pub fail_fast: bool,
    pub rebuild_index: bool,
    pub record_telemetry: bool,
    pub threads: usize,
    pub enabled_categories: Vec<RuleCategory>,
    pub enabled_languages: Vec<String>,
    pub extra_ignores: Vec<String>,
    pub muted_warn_rules: Vec<String>,
}

impl Default for CheckConfig {
    fn default() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        Self {
            tier: TierLevel::Tier3Deep,
            strict: false,
            use_cache: true,
            fail_fast: false,
            rebuild_index: false,
            record_telemetry: true,
            threads,
            enabled_categories: RuleCategory::all(),
            enabled_languages: Vec::new(), // 비어 있으면 11대 체커 + .syn 전체 활성
            extra_ignores: Vec::new(),
            muted_warn_rules: Vec::new(),
        }
    }
}

impl CheckConfig {
    pub fn strict(mut self, enabled: bool) -> Self {
        self.strict = enabled;
        self
    }

    pub fn tier(mut self, tier: TierLevel) -> Self {
        self.tier = tier;
        self
    }

    pub fn use_cache(mut self, enabled: bool) -> Self {
        self.use_cache = enabled;
        self
    }

    pub fn fail_fast(mut self, enabled: bool) -> Self {
        self.fail_fast = enabled;
        self
    }

    pub fn is_category_enabled(&self, cat: RuleCategory) -> bool {
        self.enabled_categories.contains(&cat)
    }

    /// 프로젝트 루트의 `.synapse-check.toml` 및 학습된 `.synapse-check/learned_rules.toml`을 병합 로드
    pub fn load_from_workspace(root: &Path) -> Self {
        let mut cfg = Self::default();
        let cfg_path = root.join(CONFIG_FILE_NAME);
        if let Ok(text) = fs::read_to_string(&cfg_path) {
            apply_simple_toml(&text, &mut cfg);
        }
        let learned_path = root.join(STATE_DIR_NAME).join(LEARNED_RULES_FILE_NAME);
        if let Ok(text) = fs::read_to_string(&learned_path) {
            apply_simple_toml(&text, &mut cfg);
        }
        cfg
    }

    pub fn state_dir(&self, root: &Path) -> PathBuf {
        root.join(STATE_DIR_NAME)
    }
}

/// 외부 TOML 파서 없이 `.synapse-check.toml` 기본 키/배열을 안전하게 파싱
fn apply_simple_toml(text: &str, cfg: &mut CheckConfig) {
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "strict" => cfg.strict = val == "true",
            "use_cache" => cfg.use_cache = val != "false",
            "fail_fast" => cfg.fail_fast = val == "true",
            "tier" => {
                if val == "1" {
                    cfg.tier = TierLevel::Tier1Fast;
                } else if val == "2" {
                    cfg.tier = TierLevel::Tier2Index;
                } else if val == "3" {
                    cfg.tier = TierLevel::Tier3Deep;
                }
            }
            "ignore" => {
                for item in parse_toml_string_array(val) {
                    if !cfg.extra_ignores.contains(&item) {
                        cfg.extra_ignores.push(item);
                    }
                }
            }
            "mute_warn_rules" => {
                for item in parse_toml_string_array(val) {
                    // 안전 잠금: 보안/구문/소유권 ERROR 규칙은 절대 자동 완화 불가
                    if !item.starts_with("SEC")
                        && !item.starts_with("SYN")
                        && !item.starts_with("RS-BORROW")
                        && !cfg.muted_warn_rules.contains(&item)
                    {
                        cfg.muted_warn_rules.push(item);
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_toml_string_array(val: &str) -> Vec<String> {
    let trimmed = val.trim().trim_start_matches('[').trim_end_matches(']');
    trimmed
        .split(',')
        .map(|s| s.trim().trim_matches('"').trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}
