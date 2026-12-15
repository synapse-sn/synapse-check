//! Synapse Check 통합 검증 테스트 스위트
//! - 11대 체커 (8대 표준 언어 + 3대 시스템 무결성) + `.syn`
//! - Tier 3A: TypeScript 제네릭/유니온/인자/const 타입 추론
//! - Tier 3B: Rust NLL Borrow Checker (Use-After-Move, Aliasing, Mutability, Dangling Ref) & Trait Solver
//! - Tier 4: 시계열 텔레메트리, EMA 핫스팟, 품질 드리프트, 안전 잠금 자기 보정

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use synapse_check::{
    analyze_trend, calibrate_learned_rules, compute_hotspots, CheckConfig, CheckEngine,
    TelemetryRecord, TierLevel,
};

fn make_temp_workspace(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("synapse_check_test_{tag}_{nanos}"));
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn test_rust_nll_borrow_checker_and_trait_solver() {
    let dir = make_temp_workspace("rs_borrow");
    let rs_code = r#"
pub trait Verifier {
    fn verify(&self) -> bool;
    fn name(&self) -> &'static str;
}

pub struct MyVerifier;

impl Verifier for MyVerifier {
    fn verify(&self) -> bool {
        true
    }
    // name() 의도적 미구현 -> RS-TRAIT-001
}

fn bad_use_after_move() {
    let s = String::from("synapse");
    let t = s;
    let _len = s.len(); // RS-BORROW-001
    let _ = t;
}

fn bad_aliasing_mut() {
    let mut v = vec![1, 2, 3];
    let r1 = &mut v;
    let r2 = &mut v; // RS-BORROW-002 (r1이 아래에서 사용되므로 활성)
    let _ = (r1, r2);
}

fn bad_immutable_write() {
    let x = 10;
    x = 20; // RS-BORROW-003
}

fn bad_dangling_ref() -> &String {
    let local = String::from("oops");
    return &local; // RS-BORROW-004
}

fn good_nll_non_overlapping() {
    let mut v = vec![1, 2];
    let r1 = &v;
    let _n = r1.len();
    // r1의 마지막 사용이 끝났으므로 NLL 하에서 아래 &mut 대여는 정상 허용되어야 함
    let r2 = &mut v;
    let _ = r2;
}
"#;
    fs::write(dir.join("sample.rs"), rs_code).unwrap();

    let mut cfg = CheckConfig::default().tier(TierLevel::Tier3Deep).use_cache(false);
    cfg.record_telemetry = false;
    let report = CheckEngine::new(cfg).run_path(&dir).unwrap();
    let ids: Vec<&str> = report.diagnostics.iter().map(|d| d.rule_id.as_str()).collect();

    assert!(ids.contains(&"RS-TRAIT-001"), "트레이트 미구현 누락: {ids:?}");
    assert!(ids.contains(&"RS-BORROW-001"), "Use-After-Move 누락: {ids:?}");
    assert!(ids.contains(&"RS-BORROW-002"), "Aliasing 충돌 누락: {ids:?}");
    assert!(ids.contains(&"RS-BORROW-003"), "불변 수정 누락: {ids:?}");
    assert!(ids.contains(&"RS-BORROW-004"), "Dangling Ref 누락: {ids:?}");

    // good_nll_non_overlapping 함수(40줄 이후)에서는 RS-BORROW-002가 오탐되지 않아야 함
    let nll_fp = report
        .diagnostics
        .iter()
        .any(|d| d.rule_id == "RS-BORROW-002" && d.span.line >= 40);
    assert!(!nll_fp, "NLL 비겹침 대여에서 오탐 발생!");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_ts_deep_typecheck_and_svelte_and_contracts() {
    let dir = make_temp_workspace("ts_contract");
    fs::write(
        dir.join("backend.rs"),
        r#"
#[tauri::command]
pub fn existing_cmd() -> bool { true }
"#,
    )
    .unwrap();

    fs::write(
        dir.join("app.ts"),
        r#"
const count: number = "not_a_number";
count = 42;
function add(a: number, b: number): number {
  return a + b;
}
add(1, "two");
add(1);
invoke("missing_cmd");
"#,
    )
    .unwrap();

    fs::write(
        dir.join("Broken.svelte"),
        r#"
<script lang="ts">
  let x = $state(0);
  export let legacy = 1;
</script>
{#if x > 0}
  <p>hi</p>
{/each}
"#,
    )
    .unwrap();

    let mut cfg = CheckConfig::default().tier(TierLevel::Tier3Deep).use_cache(false);
    cfg.record_telemetry = false;
    let report = CheckEngine::new(cfg).run_path(&dir).unwrap();
    let ids: Vec<&str> = report.diagnostics.iter().map(|d| d.rule_id.as_str()).collect();

    assert!(ids.contains(&"TS-TYPE-001"), "TS 타입 불일치 누락: {ids:?}");
    assert!(ids.contains(&"TS-TYPE-002"), "TS const 재할당 누락: {ids:?}");
    assert!(ids.contains(&"TS-TYPE-003"), "TS 인자 개수 불일치 누락: {ids:?}");
    assert!(ids.contains(&"TS-TYPE-004"), "TS 인자 타입 불일치 누락: {ids:?}");
    assert!(ids.contains(&"CON001"), "Tauri IPC 계약 위반 누락: {ids:?}");
    assert!(ids.contains(&"SYN022"), "Svelte 블록 불일치 누락: {ids:?}");
    assert!(ids.contains(&"TS-SVELTE-001"), "Svelte 5 Runes 혼용 경고 누락: {ids:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_all_11_checkers_and_cycles_and_security() {
    let dir = make_temp_workspace("polyglot11");

    // 1) 순환 의존성 A <-> B + 깨진 import
    fs::write(dir.join("a.ts"), "import './b';\nimport './missing';\n").unwrap();
    fs::write(dir.join("b.ts"), "import './a';\n").unwrap();

    // 2) Java 클래스명 불일치
    fs::write(dir.join("Hello.java"), "public class WrongName { }\n").unwrap();

    // 3) C++ 미닫힘 #if + 위험 함수
    fs::write(dir.join("util.cpp"), "#ifdef WIN32\nvoid f(char* a, char* b) { strcpy(a, b); }\n").unwrap();

    // 4) Python 타입 힌트 불일치 + 탭/스페이스 혼용
    fs::write(dir.join("script.py"), "def f():\n\t x: int = \"bad\"\n").unwrap();

    // 5) JSON 스키마 오류
    fs::write(dir.join("broken.json"), "{\"a\": 1,}\n").unwrap();

    // 6) 손상된 PE DLL 바이너리
    fs::write(dir.join("bad.dll"), vec![0u8; 128]).unwrap();

    // 7) 미닫힘 NSIS Section
    fs::write(dir.join("setup.nsi"), "Section \"Main\"\n  SetOutPath $INSTDIR\n").unwrap();

    // 8) Go / C# / .syn 정상 파일
    fs::write(dir.join("main.go"), "package main\nfunc main() {}\n").unwrap();
    fs::write(dir.join("Program.cs"), "public class Program { }\n").unwrap();
    fs::write(dir.join("policy.syn"), "policy safe_mode { }\n").unwrap();

    // 9) 보안: SQLi 패턴
    fs::write(
        dir.join("db.ts"),
        "const q = `SELECT * FROM users WHERE id = ${userId}`;\n",
    )
    .unwrap();

    let mut cfg = CheckConfig::default().tier(TierLevel::Tier3Deep).use_cache(false);
    cfg.record_telemetry = false;
    let report = CheckEngine::new(cfg).run_path(&dir).unwrap();
    let ids: Vec<&str> = report.diagnostics.iter().map(|d| d.rule_id.as_str()).collect();

    assert!(ids.contains(&"IMP001"), "깨진 import 누락: {ids:?}");
    assert!(ids.contains(&"IMP002"), "순환 import 누락: {ids:?}");
    assert!(ids.contains(&"SYN011"), "Java 클래스명 불일치 누락: {ids:?}");
    assert!(ids.contains(&"SYN010"), "C++ #if 미닫힘 누락: {ids:?}");
    assert!(ids.contains(&"SEC005"), "C++ strcpy 경고 누락: {ids:?}");
    assert!(ids.contains(&"SYN030"), "Python 들여쓰기 혼용 누락: {ids:?}");
    assert!(ids.contains(&"PY-TYPE-001"), "Python 타입 힌트 오류 누락: {ids:?}");
    assert!(ids.contains(&"SYS001"), "JSON 후행 쉼표 오류 누락: {ids:?}");
    assert!(ids.contains(&"SYS011"), "PE DLL 손상 오류 누락: {ids:?}");
    assert!(ids.contains(&"SYS020"), "NSIS Section 미닫힘 누락: {ids:?}");
    assert!(ids.contains(&"SEC002"), "SQLi 패턴 오류 누락: {ids:?}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_tier4_time_series_drift_hotspots_and_safe_calibration() {
    let dir = make_temp_workspace("ts_adaptive");
    let history = vec![
        TelemetryRecord {
            timestamp_sec: 1,
            total_files: 100,
            cached_files: 0,
            error_count: 1,
            warning_count: 1,
            duration_ms: 40,
            failing_files: vec!["src/hot.rs".into()],
            ignored_rules: vec!["HYG001".into(), "SEC001".into()],
        },
        TelemetryRecord {
            timestamp_sec: 2,
            total_files: 100,
            cached_files: 90,
            error_count: 2,
            warning_count: 2,
            duration_ms: 42,
            failing_files: vec!["src/hot.rs".into()],
            ignored_rules: vec!["HYG001".into(), "SEC001".into()],
        },
        TelemetryRecord {
            timestamp_sec: 3,
            total_files: 100,
            cached_files: 90,
            error_count: 3,
            warning_count: 3,
            duration_ms: 41,
            failing_files: vec!["src/hot.rs".into(), "src/cold.ts".into()],
            ignored_rules: vec!["HYG001".into(), "SEC001".into()],
        },
        TelemetryRecord {
            timestamp_sec: 4,
            total_files: 100,
            cached_files: 90,
            error_count: 4,
            warning_count: 4,
            duration_ms: 250, // 급격한 속도 회귀 (> 2.2 sigma)
            failing_files: vec!["src/hot.rs".into()],
            ignored_rules: vec!["HYG001".into(), "RS-BORROW-001".into()],
        },
    ];

    let trend = analyze_trend(&history);
    assert!(trend.speed_anomaly_detected, "속도 이상 탐지 실패");
    assert!(trend.quality_drift_detected, "품질 드리프트 탐지 실패");

    let hotspots = compute_hotspots(&history, 5);
    assert_eq!(hotspots[0].rel_path, "src/hot.rs");
    assert_eq!(hotspots[0].failure_runs, 4);

    let prop = calibrate_learned_rules(&dir, &history, true).unwrap();
    let muted: Vec<&str> = prop.suggested_mute_warn_rules.iter().map(|(r, _)| r.as_str()).collect();
    assert!(muted.contains(&"HYG001"), "반복 WARN 보정 누락");
    assert!(!muted.contains(&"SEC001"), "보안 ERROR 규칙이 잘못 완화됨!");
    assert!(!muted.contains(&"RS-BORROW-001"), "소유권 ERROR 규칙이 잘못 완화됨!");
    assert!(prop.saved_path.is_some());

    let _ = fs::remove_dir_all(&dir);
}
