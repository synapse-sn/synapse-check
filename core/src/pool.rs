//! 순수 std 기반 락프리(Lock-Free) Work-Stealing 병렬 맵 (외부 크레이트 0개)
//! - `AtomicUsize` 청크 분배 + 스레드별 로컬 수집으로 Mutex 경합 0회 달성

use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

/// 슬라이스 항목을 `threads`개의 OS 스레드로 락프리 병렬 매핑 (원본 순서 보존)
pub fn parallel_map<T, R, F>(items: &[T], threads: usize, f: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let n = items.len();
    if n == 0 {
        return Vec::new();
    }
    let worker_count = threads.clamp(1, n);
    if worker_count <= 1 || n < 8 {
        return items.iter().map(f).collect();
    }

    let chunk_size = (n / (worker_count * 4)).clamp(1, 64);
    let cursor = AtomicUsize::new(0);

    let per_worker: Vec<Vec<(usize, R)>> = thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            let cursor_ref = &cursor;
            let f_ref = &f;
            handles.push(scope.spawn(move || {
                let mut local = Vec::with_capacity(n / worker_count + chunk_size);
                loop {
                    let start = cursor_ref.fetch_add(chunk_size, Ordering::Relaxed);
                    if start >= n {
                        break;
                    }
                    let end = (start + chunk_size).min(n);
                    for idx in start..end {
                        local.push((idx, f_ref(&items[idx])));
                    }
                }
                local
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });

    let mut ordered: Vec<Option<R>> = (0..n).map(|_| None).collect();
    for chunk in per_worker {
        for (idx, val) in chunk {
            ordered[idx] = Some(val);
        }
    }
    ordered.into_iter().flatten().collect()
}
