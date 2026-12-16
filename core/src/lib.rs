//! Synapse 0-Dep 공통 코어 크레이트 (`synapse_core`)
//! - 외부 크레이트 0개 (100% 순수 Rust `std`)
//! - `synapse-check`, `synapse-security`가 공유하는 락프리 병렬 풀 및 FIPS 180-4 SHA-256

pub mod pool;
pub mod sha256;
pub mod ts_math;

pub use pool::parallel_map;
pub use sha256::{hex_encode, sha256_hex, sha256_raw, Sha256Hasher};
pub use ts_math::{compute_ema_risk_map, compute_mean_and_zscore};
