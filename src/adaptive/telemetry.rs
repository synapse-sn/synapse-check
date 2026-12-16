//! 순수 Rust Append-Only 시계열 텔레메트리 저장소 (`.synapse-check/telemetry.tsdb`)

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::{STATE_DIR_NAME, TELEMETRY_FILE_NAME, TELEMETRY_MAX_RECORDS};

/// 단일 검증 실행의 시계열 스냅샷 레코드
#[derive(Debug, Clone)]
pub struct TelemetryRecord {
    pub timestamp_sec: u64,
    pub total_files: usize,
    pub cached_files: usize,
    pub error_count: usize,
    pub warning_count: usize,
    pub duration_ms: u64,
    pub failing_files: Vec<String>,
    pub ignored_rules: Vec<String>,
}

impl TelemetryRecord {
    pub fn now_unix_sec() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    fn serialize_line(&self) -> String {
        let fails = self.failing_files.join(",");
        let ignores = self.ignored_rules.join(",");
        format!(
            "TS1\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\n",
            self.timestamp_sec,
            self.total_files,
            self.cached_files,
            self.error_count,
            self.warning_count,
            self.duration_ms,
            fails,
            ignores
        )
    }

    fn parse_line(line: &str) -> Option<Self> {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() < 9 || parts[0] != "TS1" {
            return None;
        }
        let failing_files = parts[7]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        let ignored_rules = parts[8]
            .split(',')
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string())
            .collect();
        Some(Self {
            timestamp_sec: parts[1].parse().ok()?,
            total_files: parts[2].parse().ok()?,
            cached_files: parts[3].parse().ok()?,
            error_count: parts[4].parse().ok()?,
            warning_count: parts[5].parse().ok()?,
            duration_ms: parts[6].parse().ok()?,
            failing_files,
            ignored_rules,
        })
    }
}

/// 로컬 시계열 저장소
#[derive(Debug, Default)]
pub struct TimeSeriesStore {
    pub records: Vec<TelemetryRecord>,
}

impl TimeSeriesStore {
    pub fn load(root: &Path) -> Self {
        let path = root.join(STATE_DIR_NAME).join(TELEMETRY_FILE_NAME);
        let Ok(text) = fs::read_to_string(&path) else {
            return Self::default();
        };
        let records = text
            .lines()
            .filter_map(TelemetryRecord::parse_line)
            .collect();
        Self { records }
    }

    pub fn append(root: &Path, rec: &TelemetryRecord) -> Result<(), String> {
        let dir = root.join(STATE_DIR_NAME);
        fs::create_dir_all(&dir).map_err(|e| format!("시계열 디렉토리 생성 실패: {e}"))?;
        let path = dir.join(TELEMETRY_FILE_NAME);

        // O(1) 빠른 경로: 파일 크기가 컴팩션 임계치(512KB) 미만이면 전량 로드 없이 즉시 append
        const COMPACT_TRIGGER_BYTES: u64 = 512 * 1024;
        let file_size = fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
        if file_size >= COMPACT_TRIGGER_BYTES {
            let existing = Self::load(root);
            if existing.records.len() >= TELEMETRY_MAX_RECORDS {
                let keep_from = existing.records.len() - (TELEMETRY_MAX_RECORDS / 2);
                let mut buf = String::new();
                for r in &existing.records[keep_from..] {
                    buf.push_str(&r.serialize_line());
                }
                buf.push_str(&rec.serialize_line());
                return fs::write(&path, buf).map_err(|e| format!("시계열 컴팩션 실패: {e}"));
            }
        }

        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .map_err(|e| format!("시계열 로그 열기 실패: {e}"))?;
        file.write_all(rec.serialize_line().as_bytes())
            .map_err(|e| format!("시계열 레코드 기록 실패: {e}"))
    }
}
