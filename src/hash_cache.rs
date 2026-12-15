//! 순수 Rust SHA-256 해시 및 증분 검증 캐시 (외부 크레이트 0개)

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::{RuleCategory, CACHE_FILE_NAME, STATE_DIR_NAME};
use crate::diagnostic::{Diagnostic, Severity, Span};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// 순수 Rust `std` SHA-256 구현 (Zero-Copy 스트리밍 청크 처리, 16진수 64자 문자열 반환)
pub fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut w = [0u32; 64];

    let process_block = |chunk: &[u8], h: &mut [u32; 8], w: &mut [u32; 64]| {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    };

    let mut chunks = data.chunks_exact(64);
    for chunk in &mut chunks {
        process_block(chunk, &mut h, &mut w);
    }

    // 마지막 잔여 바이트 + 패딩을 스택 128바이트 버퍼에서 Zero-Alloc 처리
    let rem = chunks.remainder();
    let mut tail = [0u8; 128];
    tail[..rem.len()].copy_from_slice(rem);
    tail[rem.len()] = 0x80;
    let total_tail = if rem.len() < 56 { 64 } else { 128 };
    tail[total_tail - 8..total_tail].copy_from_slice(&bit_len.to_be_bytes());
    for chunk in tail[..total_tail].chunks_exact(64) {
        process_block(chunk, &mut h, &mut w);
    }

    let mut out = String::with_capacity(64);
    for word in h {
        use std::fmt::Write as _;
        let _ = write!(out, "{:08x}", word);
    }
    out
}

/// 캐시된 파일별 진단 기록 (mtime + size 1차 메타데이터 Fast Path 지원)
#[derive(Debug, Clone)]
pub struct CachedFileEntry {
    pub sha256: String,
    pub size: u64,
    pub mtime_sec: u64,
    pub diagnostics: Vec<Diagnostic>,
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
                        },
                    );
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
        }
        fs::write(&path, buf).map_err(|e| format!("캐시 파일 저장 실패: {e}"))
    }
}
