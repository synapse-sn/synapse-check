//! 시계열 기반 자기 개선(Self-Improvement) 알고리즘 (외부 의존성 0개, 순수 정수/표준 통계)
//! 1) EMA 위험도 기반 Fail-Fast 예측 파일 우선 정렬
//! 2) Z-Score 기반 속도 회귀 & 품질 드리프트 이상 탐지
//! 3) 버그 위험 핫스팟 TOP-N 분석
//! 4) 반복 `synapse-ignore` 시계열 기반 안전한 WARN 규칙 자기 보정 (ERROR 규칙 절대 보호)

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::adaptive::telemetry::TelemetryRecord;
use crate::config::{
    ANOMALY_ZSCORE_THRESHOLD_X100, DRIFT_WINDOW_MIN_RUNS, EMA_ALPHA_DEN, EMA_ALPHA_NUM,
    LEARNED_RULES_FILE_NAME, SELF_CALIBRATE_MIN_IGNORES, STATE_DIR_NAME,
};
use crate::fs_walker::DiscoveredFile;

/// 핫스팟 위험 파일 항목
#[derive(Debug, Clone)]
pub struct HotspotEntry {
    pub rel_path: String,
    pub ema_risk_x1000: u64,
    pub failure_runs: usize,
}

/// 시계열 추세 & 이상 탐지 리포트
#[derive(Debug, Clone, Default)]
pub struct TrendReport {
    pub total_runs: usize,
    pub mean_duration_ms: u64,
    pub latest_duration_ms: u64,
    pub duration_zscore_x100: i64,
    pub speed_anomaly_detected: bool,
    pub quality_drift_detected: bool,
    pub latest_errors: usize,
    pub latest_warnings: usize,
    pub summary_note: String,
}

/// 자기 보정 제안 결과
#[derive(Debug, Clone, Default)]
pub struct CalibrationProposal {
    pub suggested_mute_warn_rules: Vec<(String, usize)>,
    pub saved_path: Option<String>,
}

/// 1) EMA 위험도 점수로 파일 검사 순서를 Fail-Fast 예측 정렬 (과거 오류가 잦았던 파일 우선)
pub fn prioritize_files_by_risk(files: &mut [DiscoveredFile], history: &[TelemetryRecord]) {
    if history.is_empty() || files.len() < 2 {
        return;
    }
    let risk_map = compute_ema_risk_map(history);
    files.sort_by(|a, b| {
        let ra = risk_map.get(&a.rel_path).map(|v| v.0).unwrap_or(0);
        let rb = risk_map.get(&b.rel_path).map(|v| v.0).unwrap_or(0);
        rb.cmp(&ra).then_with(|| a.rel_path.cmp(&b.rel_path))
    });
}

/// 2) 버그 위험 핫스팟 TOP-N 산출
pub fn compute_hotspots(history: &[TelemetryRecord], top_n: usize) -> Vec<HotspotEntry> {
    let risk_map = compute_ema_risk_map(history);
    let mut list: Vec<HotspotEntry> = risk_map
        .into_iter()
        .filter(|(_, (ema, cnt))| *ema > 0 && *cnt > 0)
        .map(|(rel_path, (ema_risk_x1000, failure_runs))| HotspotEntry {
            rel_path,
            ema_risk_x1000,
            failure_runs,
        })
        .collect();
    list.sort_by(|a, b| {
        b.ema_risk_x1000
            .cmp(&a.ema_risk_x1000)
            .then_with(|| b.failure_runs.cmp(&a.failure_runs))
    });
    list.truncate(top_n);
    list
}

fn compute_ema_risk_map(history: &[TelemetryRecord]) -> HashMap<String, (u64, usize)> {
    // rel_path -> (ema_x1000, failure_count)
    let mut map: HashMap<String, (u64, usize)> = HashMap::new();
    for rec in history {
        // 기존 항목 감쇠
        for (ema, _) in map.values_mut() {
            *ema = (*ema * (EMA_ALPHA_DEN - EMA_ALPHA_NUM)) / EMA_ALPHA_DEN;
        }
        // 이번 실행에서 실패한 파일에 EMA 가중치 가산
        for f in &rec.failing_files {
            let entry = map.entry(f.clone()).or_insert((0, 0));
            entry.0 += (1000 * EMA_ALPHA_NUM) / EMA_ALPHA_DEN;
            entry.1 += 1;
        }
    }
    map
}

/// 3) 시계열 추세 & Z-Score 속도 회귀 / 품질 드리프트 이상 탐지
pub fn analyze_trend(history: &[TelemetryRecord]) -> TrendReport {
    let n = history.len();
    if n == 0 {
        return TrendReport {
            summary_note: "누적된 시계열 실행 기록이 아직 없습니다.".to_string(),
            ..TrendReport::default()
        };
    }

    let latest = &history[n - 1];
    let sum_ms: u64 = history.iter().map(|r| r.duration_ms).sum();
    let mean_ms = sum_ms / (n as u64);

    let mut zscore_x100: i64 = 0;
    let mut speed_anomaly = false;
    if n >= DRIFT_WINDOW_MIN_RUNS {
        let baseline = &history[..n - 1];
        let b_mean = (baseline.iter().map(|r| r.duration_ms).sum::<u64>() as f64) / (baseline.len() as f64);
        let var = baseline
            .iter()
            .map(|r| {
                let d = (r.duration_ms as f64) - b_mean;
                d * d
            })
            .sum::<f64>()
            / (baseline.len() as f64);
        let std_dev = var.sqrt().max(1.0);
        let z = ((latest.duration_ms as f64) - b_mean) / std_dev;
        zscore_x100 = (z * 100.0) as i64;
        if zscore_x100 >= ANOMALY_ZSCORE_THRESHOLD_X100 && latest.duration_ms > mean_ms + 30 {
            speed_anomaly = true;
        }
    }

    // 품질 드리프트: 최근 3회 연속 (오류 + 경고) 총합이 단조 증가했는지 검사
    let quality_drift = if n >= 3 {
        let a = history[n - 3].error_count + history[n - 3].warning_count;
        let b = history[n - 2].error_count + history[n - 2].warning_count;
        let c = history[n - 1].error_count + history[n - 1].warning_count;
        c > b && b > a && c >= 3
    } else {
        false
    };

    let note = if speed_anomaly && quality_drift {
        "경보: 검증 속도 급증(회귀) 및 경고/오류 연속 상승 드리프트가 동시에 감지되었습니다."
    } else if speed_anomaly {
        "경보: 최근 실행 시간이 평소 시계열 대비 2.2σ 이상 급증했습니다."
    } else if quality_drift {
        "경보: 최근 3회 연속 오류/경고 건수가 증가하는 품질 드리프트가 감지되었습니다."
    } else {
        "정상: 검증 속도 및 코드 품질 시계열이 안정 범위 내에 있습니다."
    };

    TrendReport {
        total_runs: n,
        mean_duration_ms: mean_ms,
        latest_duration_ms: latest.duration_ms,
        duration_zscore_x100: zscore_x100,
        speed_anomaly_detected: speed_anomaly,
        quality_drift_detected: quality_drift,
        latest_errors: latest.error_count,
        latest_warnings: latest.warning_count,
        summary_note: note.to_string(),
    }
}

/// 4) 반복 `synapse-ignore` 시계열 기반 오탐 자기 보정 (`learned_rules.toml` 자동 생성)
pub fn calibrate_learned_rules(
    root: &Path,
    history: &[TelemetryRecord],
    apply: bool,
) -> Result<CalibrationProposal, String> {
    let mut counts: HashMap<String, usize> = HashMap::new();
    for rec in history {
        for rule in &rec.ignored_rules {
            // 안전 불변식: 보안(SEC), 구문(SYN), 소유권(RS-BORROW), 계약(CON) 규칙은 절대 자동 완화 금지
            if rule == "ALL"
                || rule.starts_with("SEC")
                || rule.starts_with("SYN")
                || rule.starts_with("RS-BORROW")
                || rule.starts_with("CON")
            {
                continue;
            }
            *counts.entry(rule.clone()).or_insert(0) += 1;
        }
    }

    let mut suggested: Vec<(String, usize)> = counts
        .into_iter()
        .filter(|(_, c)| *c >= SELF_CALIBRATE_MIN_IGNORES)
        .collect();
    suggested.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

    let mut saved_path = None;
    if apply && !suggested.is_empty() {
        let dir = root.join(STATE_DIR_NAME);
        fs::create_dir_all(&dir).map_err(|e| format!("학습 규칙 디렉토리 생성 실패: {e}"))?;
        let p = dir.join(LEARNED_RULES_FILE_NAME);
        let rules_csv = suggested
            .iter()
            .map(|(r, _)| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(", ");
        let body = format!(
            "# Synapse Check 시계열 자기 보정 규칙 (자동 생성 — 보안/구문/소유권 ERROR 제외)\nmute_warn_rules = [{rules_csv}]\n"
        );
        fs::write(&p, body).map_err(|e| format!("학습 규칙 저장 실패: {e}"))?;
        saved_path = Some(p.display().to_string());
    }

    Ok(CalibrationProposal {
        suggested_mute_warn_rules: suggested,
        saved_path,
    })
}
