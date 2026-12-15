# Synapse Check (`synapse-check`)

**외부 크레이트 0개 (100% 순수 Rust `std`)** 초고속 11대 언어/시스템 심층 컴파일러 검증기 & 시계열 자기 개선 듀얼 크레이트 (`[lib]` + `[[bin]]`).

## 주요 특징
- **Zero-Dependency**: `cargo tree` 단일 노드(외부 크레이트 0개), 단일 실행 파일 **~910 KB**
- **11대 언어·시스템 체커 + `.syn`**: Rust, Svelte 5, TypeScript/JavaScript, Java, C/C++, C#, Go, Python, Schema(JSON/TOML/YAML), Native Binary(PE/ELF/Mach-O), NSIS, Synapse DSL(`.syn`)
- **4-Tier 검증 파이프라인**:
  - **Tier 1 (`--fast`)**: 구문 · 순환/깨진 Import DAG · 위생 · Tauri/Bun FFI 계약
  - **Tier 2~3**: `node_modules` `.d.ts` 병렬/선별 영구 인덱스, TS/Svelte 구조적·제네릭 타입 추론, Rust NLL 소유권/대여 검사기(Borrow Checker) & Trait Solver
  - **Tier 4**: `.synapse-check/telemetry.tsdb` 시계열 드리프트 탐지(`trend`), EMA 버그 핫스팟 TOP-10(`hotspots`), 안전 WARN 규칙 자동 보정(`calibrate`)
- **0-Read 증분 캐시**: `mtime + size` 메타데이터 Fast Path로 1,000파일 재검증 **1~2 ms**(엔진)

## 빠른 시작

```powershell
# 전체 심층 검증 (Tier 1~3)
synapse-check .

# CI 초고속 게이트 (Tier 1)
synapse-check . --fast --strict

# 특정 언어만 선택 + JSON / SARIF 출력
synapse-check . --lang rust,ts,svelte -j
synapse-check . --sarif

# 시계열 분석 & 자기 개선
synapse-check trend .
synapse-check hotspots .
synapse-check calibrate . --apply
```

## 빌드 및 테스트

```powershell
cargo build --release
cargo test --release --test integration_tests
```

> 보안 감사(시크릿·SQLi·PE Authenticode) 및 RFC 8032 Ed25519/HMAC 암호화 서명은 전용 도구 [`synapse-security`](https://github.com/synapse-sn/synapse-security)를 사용하세요.
