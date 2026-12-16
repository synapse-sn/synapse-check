//! 시계열 통계 공통 커널 (EMA 위험도 맵 · 평균/Z-Score 이상 탐지 · 외부 크레이트 0개)

use std::collections::HashMap;

/// 일련의 관측치(`baseline`) 대비 최신값(`latest`)의 평균과 Z-Score 산출
pub fn compute_mean_and_zscore(baseline: &[f64], latest: f64) -> (f64, f64) {
    if baseline.is_empty() {
        return (0.0, 0.0);
    }
    let n = baseline.len() as f64;
    let mean = baseline.iter().sum::<f64>() / n;
    let var = baseline.iter().map(|v| (v - mean).powi(2)).sum::<f64>() / n;
    let std = var.sqrt();
    if std < 1e-6 {
        if latest > mean + 0.5 {
            (mean, 3.0)
        } else {
            (mean, 0.0)
        }
    } else {
        (mean, (latest - mean) / std)
    }
}

/// 반복 이벤트(실패 파일 / 위협 파일) 이력에서 지수이동평균(EMA x1000) 위험도 맵 계산
pub fn compute_ema_risk_map<'a, I, J>(
    runs: I,
    alpha_num: u64,
    alpha_den: u64,
) -> HashMap<String, (u64, usize)>
where
    I: IntoIterator<Item = J>,
    J: IntoIterator<Item = &'a str>,
{
    let den = alpha_den.max(1);
    let num = alpha_num.min(den);
    let keep = den - num;
    let add_weight = (1000 * num) / den;

    let mut map: HashMap<String, (u64, usize)> = HashMap::new();
    for hit_items in runs {
        for (ema, _) in map.values_mut() {
            *ema = (*ema * keep) / den;
        }
        for key in hit_items {
            let entry = map.entry(key.to_string()).or_insert((0, 0));
            entry.0 += add_weight;
            entry.1 += 1;
        }
    }
    map
}
