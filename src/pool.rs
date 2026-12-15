//! 순수 std 기반 고정 워커 스레드 풀 (외부 크레이트 rayon 없이 병렬 실행)

use std::sync::{Arc, Mutex};
use std::thread;

/// 슬라이스 항목을 `threads`개의 OS 스레드로 안전하게 병렬 매핑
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

    let next_idx = Arc::new(Mutex::new(0usize));
    let results: Arc<Mutex<Vec<Option<R>>>> =
        Arc::new(Mutex::new((0..n).map(|_| None).collect()));

    thread::scope(|scope| {
        for _ in 0..worker_count {
            let next_idx = Arc::clone(&next_idx);
            let results = Arc::clone(&results);
            let f_ref = &f;
            scope.spawn(move || loop {
                let idx = {
                    let mut guard = match next_idx.lock() {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                    if *guard >= n {
                        break;
                    }
                    let cur = *guard;
                    *guard += 1;
                    cur
                };
                let out = f_ref(&items[idx]);
                if let Ok(mut rg) = results.lock() {
                    rg[idx] = Some(out);
                }
            });
        }
    });

    let mut guard = results.lock().expect("병렬 결과 잠금 획득 실패");
    guard.drain(..).flatten().collect()
}
