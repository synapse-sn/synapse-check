//! Synapse Check 초간편 CLI 파서 및 서브커맨드 실행기

use std::fs;
use std::path::{Path, PathBuf};

use crate::adaptive::{analyze_trend, calibrate_learned_rules, compute_hotspots, TimeSeriesStore};
use crate::config::{CheckConfig, RuleCategory, TierLevel, CONFIG_FILE_NAME};
use crate::reporter::{format_report, OutputFormat};
use crate::CheckEngine;

const HELP_TEXT: &str = "\
Synapse Check v0.1.0 (외부 의존성 0개 · 순수 Rust 11대 언어/시스템 심층 컴파일러 검증기)

기본 사용법:
  synapse-check [경로] [옵션]             현재 프로젝트 전체 심층 검증 (Tier 1~3)

서브커맨드:
  synapse-check trend [경로]                  시계열 추세(속도 회귀 · 품질 드리프트) 리포트
  synapse-check hotspots [경로]               시계열 EMA 기반 버그 위험 핫스팟 TOP-10
  synapse-check calibrate [경로] [--apply]    반복 오탐 기반 맞춤 규칙 자동 제안/적용
  synapse-check init [경로]                   .synapse-check.toml 기본 설정 파일 생성
  (※ 보안 감사 및 Ed25519/HMAC 암호화 서명은 전용 도구 `synapse-security`를 사용하세요)

자주 쓰는 옵션:
  --fast                 Tier 1 초고속 게이트만 실행 (구문·보안·순환·계약)
  --strict               경고(Warning)도 오류(Error)로 취급 (CI 게이트용)
  --fail-fast            시계열 위험 파일 우선 검사 후 첫 오류 시 즉시 중단
  --lang <목록>          특정 언어만 선택 (예: rust,svelte,ts,java,cpp,cs,go,py,schema,native,nsis,syn)
  -F, --filter <카테고리> 규칙 필터링 (syntax,import,security,hygiene,contract,semantic,system)
  -j, --json             JSON 리포트 출력
  --sarif                GitHub Code Scanning SARIF 2.1.0 출력
  --no-cache             증분 캐시 무시하고 전체 콜드 재검증
  --rebuild-index        .d.ts / 크레이트 심볼 인덱스 강제 재구축
  -q, --quiet            요약 배너 숨김
  -v, --version          버전 출력
  -h, --help             도움말 보기";

pub fn run_cli(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP_TEXT}");
        return 0;
    }
    if args.iter().any(|a| a == "-v" || a == "--version") {
        println!("synapse-check 0.1.0 (zero-dependency rust std)");
        return 0;
    }

    // 서브커맨드 분기
    if let Some(cmd) = args.first().map(|s| s.as_str()) {
        match cmd {
            "init" => return cmd_init(args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))),
            "trend" => return cmd_trend(args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))),
            "hotspots" => return cmd_hotspots(args.get(1).map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."))),
            "calibrate" => {
                let apply = args.iter().any(|a| a == "--apply");
                let target = args
                    .iter()
                    .skip(1)
                    .find(|a| !a.starts_with('-'))
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."));
                return cmd_calibrate(&target, apply);
            }
            _ => {}
        }
    }

    let mut target = PathBuf::from(".");
    let mut format = OutputFormat::Terminal;
    let mut quiet = false;
    let mut fast = false;
    let mut strict_override = false;
    let mut fail_fast_override = false;
    let mut no_cache = false;
    let mut rebuild_index = false;
    let mut langs: Vec<String> = Vec::new();
    let mut cats: Vec<RuleCategory> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--fast" => fast = true,
            "--strict" => strict_override = true,
            "--fail-fast" => fail_fast_override = true,
            "--no-cache" => no_cache = true,
            "--rebuild-index" => rebuild_index = true,
            "-j" | "--json" => format = OutputFormat::Json,
            "--sarif" => format = OutputFormat::Sarif,
            "-q" | "--quiet" => quiet = true,
            "--lang" => {
                if let Some(val) = args.get(i + 1) {
                    langs.extend(val.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()));
                    i += 1;
                }
            }
            "-F" | "--filter" => {
                if let Some(val) = args.get(i + 1) {
                    for tok in val.split(',') {
                        match RuleCategory::from_name(tok) {
                            Some(c) => cats.push(c),
                            None => {
                                eprintln!("오류: 알 수 없는 규칙 카테고리입니다: {tok}");
                                return 2;
                            }
                        }
                    }
                    i += 1;
                }
            }
            other if !other.starts_with('-') => {
                target = PathBuf::from(other);
            }
            unknown => {
                eprintln!("오류: 알 수 없는 옵션입니다: {unknown} (--help 참고)");
                return 2;
            }
        }
        i += 1;
    }

    let workspace_root = if target.is_file() {
        target.parent().unwrap_or_else(|| Path::new(".")).to_path_buf()
    } else {
        target.clone()
    };

    let mut cfg = CheckConfig::load_from_workspace(&workspace_root);
    if fast {
        cfg.tier = TierLevel::Tier1Fast;
    }
    if strict_override {
        cfg.strict = true;
    }
    if fail_fast_override {
        cfg.fail_fast = true;
    }
    if no_cache {
        cfg.use_cache = false;
    }
    if rebuild_index {
        cfg.rebuild_index = true;
    }
    if !langs.is_empty() {
        cfg.enabled_languages = langs;
    }
    if !cats.is_empty() {
        cfg.enabled_categories = cats;
    }

    let engine = CheckEngine::new(cfg);
    match engine.run_path(&target) {
        Ok(report) => {
            print!("{}", format_report(&report, format, quiet));
            if report.has_errors() { 1 } else { 0 }
        }
        Err(err) => {
            eprintln!("[synapse-check 오류] {err}");
            2
        }
    }
}

fn cmd_init(root: PathBuf) -> i32 {
    let path = root.join(CONFIG_FILE_NAME);
    if path.exists() {
        eprintln!("이미 설정 파일이 존재합니다: {}", path.display());
        return 1;
    }
    let template = "\
# Synapse Check 설정 파일 (외부 의존성 0개)
tier = 3
strict = false
use_cache = true
fail_fast = false
ignore = [\"dist\", \"target\", \"node_modules\"]
";
    match fs::write(&path, template) {
        Ok(_) => {
            println!("설정 파일을 생성했습니다: {}", path.display());
            0
        }
        Err(e) => {
            eprintln!("설정 파일 생성 실패: {e}");
            1
        }
    }
}

fn cmd_trend(root: PathBuf) -> i32 {
    let store = TimeSeriesStore::load(&root);
    let report = analyze_trend(&store.records);
    println!("=== Synapse Check 시계열 추세 리포트 ===");
    println!("누적 실행 횟수 : {}회", report.total_runs);
    println!(
        "실행 속도      : 평균 {}ms | 최근 {}ms (Z-Score: {:.2}σ)",
        report.mean_duration_ms,
        report.latest_duration_ms,
        report.duration_zscore_x100 as f64 / 100.0
    );
    println!(
        "최근 진단      : 오류 {}건 | 경고 {}건",
        report.latest_errors, report.latest_warnings
    );
    println!("상태 진단      : {}", report.summary_note);
    0
}

fn cmd_hotspots(root: PathBuf) -> i32 {
    let store = TimeSeriesStore::load(&root);
    let list = compute_hotspots(&store.records, 10);
    println!("=== 시계열 EMA 버그 위험 핫스팟 TOP-10 ===");
    if list.is_empty() {
        println!("기록된 오류 핫스팟이 없습니다.");
        return 0;
    }
    for (idx, h) in list.iter().enumerate() {
        println!(
            "{:>2}. {} (EMA 위험도 {:.3} | 누적 실패 {}회)",
            idx + 1,
            h.rel_path,
            h.ema_risk_x1000 as f64 / 1000.0,
            h.failure_runs
        );
    }
    0
}

fn cmd_calibrate(root: &Path, apply: bool) -> i32 {
    let store = TimeSeriesStore::load(root);
    match calibrate_learned_rules(root, &store.records, apply) {
        Ok(prop) => {
            println!("=== 시계열 오탐 자기 보정 분석 ===");
            if prop.suggested_mute_warn_rules.is_empty() {
                println!("자동 완화 제안 대상 WARN 규칙이 없습니다. (보안/구문/소유권 ERROR는 영구 보호)");
                return 0;
            }
            for (rule, cnt) in &prop.suggested_mute_warn_rules {
                println!("  - {rule} (반복 억제 {cnt}회)");
            }
            if let Some(p) = prop.saved_path {
                println!("학습된 규칙을 저장했습니다: {p}");
            } else {
                println!("적용하려면 `synapse-check calibrate --apply`를 실행하세요.");
            }
            0
        }
        Err(e) => {
            eprintln!("자기 보정 실패: {e}");
            1
        }
    }
}
