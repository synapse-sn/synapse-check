//! Tier 4: 시계열 텔레메트리(.synapse-check/telemetry.tsdb) 및 자기 개선(Self-Improvement) 엔진

pub mod self_improve;
pub mod telemetry;

pub use self_improve::{
    analyze_trend, calibrate_learned_rules, compute_hotspots, prioritize_files_by_risk,
    CalibrationProposal, HotspotEntry, TrendReport,
};
pub use telemetry::{TelemetryRecord, TimeSeriesStore};
