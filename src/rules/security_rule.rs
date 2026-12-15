//! 전 언어 통합 정적 보안 감사 규칙 (하드코딩 시크릿 · SQLi · 위험 API · C/C++ 메모리 위험)

use crate::config::RuleCategory;
use crate::diagnostic::{extract_line_snippet, Diagnostic, Severity, Span};
use crate::parsers::{LanguageKind, ParsedUnit};
use crate::rules::FileCheckRule;

pub struct SecurityRule;

impl FileCheckRule for SecurityRule {
    fn category(&self) -> RuleCategory {
        RuleCategory::Security
    }

    fn check_file(&self, unit: &ParsedUnit) -> Vec<Diagnostic> {
        if unit.lang == LanguageKind::NativeBinary || unit.content.is_empty() {
            return Vec::new();
        }
        // 테스트 파일의 의도적 픽스처 오탐 방지를 위해 일부 패턴은 심각도 조절
        let is_test_file = unit.rel_path.contains("test")
            || unit.rel_path.contains("spec")
            || unit.rel_path.contains("fixture");

        let mut diags = Vec::new();
        for (idx, raw_line) in unit.content.lines().enumerate() {
            let line_no = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.is_empty()
                || trimmed.starts_with("//")
                || trimmed.starts_with('#')
                || trimmed.starts_with('*')
            {
                continue;
            }

            // 1) 하드코딩 시크릿/토큰/개인키 탐지 (SEC001)
            if has_hardcoded_secret(trimmed) && !is_test_file {
                let mut d = Diagnostic::new(
                    "SEC001",
                    RuleCategory::Security,
                    Severity::Error,
                    &unit.path,
                    Span::new(line_no, 1),
                    "하드코딩된 비밀키·API 토큰 또는 개인키 패턴이 감지되었습니다.",
                )
                .with_hint("비밀 값은 환경 변수나 별도 보안 저장소로 이동하세요.");
                if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            }

            // 2) SQL Injection 문자열 결합 패턴 탐지 (SEC002)
            if has_sqli_pattern(trimmed) && !is_test_file {
                let mut d = Diagnostic::new(
                    "SEC002",
                    RuleCategory::Security,
                    Severity::Error,
                    &unit.path,
                    Span::new(line_no, 1),
                    "문자열 결합/보간을 이용한 잠재적 SQL Injection 패턴이 감지되었습니다.",
                )
                .with_hint("파라미터 바인딩(Prepared Statement / ? / $1)을 사용하세요.");
                if let Some(sn) = extract_line_snippet(&unit.content, line_no) {
                    d = d.with_snippet(sn);
                }
                diags.push(d);
            }

            // 2.5) 취약한 암호화·서명 알고리즘 및 안전하지 않은 암호 모드 탐지 (SEC-CRYPTO-001 / 003)
            if !is_test_file && !trimmed.contains(".contains(") {
                if has_weak_crypto_hash(trimmed) {
                    diags.push(
                        Diagnostic::new(
                            "SEC-CRYPTO-001",
                            RuleCategory::Security,
                            Severity::Warning,
                            &unit.path,
                            Span::new(line_no, 1),
                            "충돌 취약점이 있는 구형 해시/서명 알고리즘(MD5/SHA-1) 사용이 감지되었습니다.",
                        )
                        .with_hint("SHA-256 / SHA-512 또는 Ed25519·HMAC-SHA256으로 교체하세요."),
                    );
                }
                if has_weak_cipher_mode(trimmed) {
                    diags.push(
                        Diagnostic::new(
                            "SEC-CRYPTO-003",
                            RuleCategory::Security,
                            Severity::Warning,
                            &unit.path,
                            Span::new(line_no, 1),
                            "취약한 블록 암호 모드(ECB) 사용이 감지되었습니다.",
                        )
                        .with_hint("인증 암호화(AES-GCM 또는 ChaCha20-Poly1305)를 사용하세요."),
                    );
                }
            }

            // 3) 언어별 위험 실행/XSS/메모리 함수 탐지 (SEC003)
            match unit.lang {
                LanguageKind::TypeScript | LanguageKind::JavaScript | LanguageKind::Svelte => {
                    if (trimmed.contains("eval(") || trimmed.contains("new Function(")) && !is_test_file {
                        diags.push(Diagnostic::new(
                            "SEC003",
                            RuleCategory::Security,
                            Severity::Error,
                            &unit.path,
                            Span::new(line_no, 1),
                            "임의 코드 실행 위험이 있는 eval()/new Function() 호출이 감지되었습니다.",
                        ));
                    }
                    if (trimmed.contains(".innerHTML =") || trimmed.contains("dangerouslySetInnerHTML"))
                        && !is_test_file
                    {
                        diags.push(Diagnostic::new(
                            "SEC004",
                            RuleCategory::Security,
                            Severity::Warning,
                            &unit.path,
                            Span::new(line_no, 1),
                            "XSS 취약점 위험이 있는 직접 HTML 주입(innerHTML)이 감지되었습니다.",
                        ));
                    }
                }
                LanguageKind::Python => {
                    if (trimmed.contains("eval(")
                        || trimmed.contains("exec(")
                        || trimmed.contains("pickle.loads("))
                        && !is_test_file
                    {
                        diags.push(Diagnostic::new(
                            "SEC003",
                            RuleCategory::Security,
                            Severity::Error,
                            &unit.path,
                            Span::new(line_no, 1),
                            "Python 임의 코드 실행 위험 함수(eval/exec/pickle.loads)가 감지되었습니다.",
                        ));
                    }
                }
                LanguageKind::Cpp => {
                    if trimmed.contains("gets(") || trimmed.contains("strcpy(") || trimmed.contains("sprintf(") {
                        diags.push(Diagnostic::new(
                            "SEC005",
                            RuleCategory::Security,
                            Severity::Warning,
                            &unit.path,
                            Span::new(line_no, 1),
                            "버퍼 오버플로 위험이 있는 C 표준 함수(gets/strcpy/sprintf)가 감지되었습니다.",
                        ));
                    }
                }
                _ => {}
            }
        }
        diags
    }
}

fn has_hardcoded_secret(line: &str) -> bool {
    if line.contains("-----BEGIN PRIVATE KEY-----")
        || line.contains("-----BEGIN RSA PRIVATE KEY-----")
        || line.contains("-----BEGIN EC PRIVATE KEY-----")
        || line.contains("-----BEGIN OPENSSH PRIVATE KEY-----")
    {
        // 규칙 탐지 코드 자체(`contains("-----BEGIN...")`)는 제외
        if !line.contains(".contains(") && !line.trim_start().starts_with('"') {
            return true;
        }
    }
    let token_prefixes: &[(&str, usize)] = &[
        ("ghp_", 16),
        ("gho_", 16),
        ("github_pat_", 16),
        ("AKIA", 12),
        ("sk-", 20),
    ];
    for &(prefix, min_tail) in token_prefixes {
        if let Some(pos) = line.find(prefix) {
            let rest = &line[pos + prefix.len()..];
            let tok_len = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '-')
                .count();
            if tok_len >= min_tail {
                return true;
            }
        }
    }
    false
}

fn has_sqli_pattern(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    let has_sql_verb = upper.contains("SELECT ")
        || upper.contains("DELETE FROM ")
        || upper.contains("UPDATE ")
        || upper.contains("INSERT INTO ");
    if !has_sql_verb {
        return false;
    }
    let has_where_or_values = upper.contains(" WHERE ") || upper.contains(" VALUES");
    if !has_where_or_values {
        return false;
    }
    // 문자열 보간(`${...}`), f-string(`{...}`), 또는 `+ variable` 결합
    line.contains("${") || line.contains("\" + ") || line.contains("' + ")
}

fn has_weak_crypto_hash(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    lower.contains("createhash('md5')")
        || lower.contains("createhash(\"md5\")")
        || lower.contains("createhash('sha1')")
        || lower.contains("createhash(\"sha1\")")
        || lower.contains("hashlib.md5(")
        || lower.contains("hashlib.sha1(")
        || lower.contains("md5.create(")
        || lower.contains("sha1.create(")
}

fn has_weak_cipher_mode(line: &str) -> bool {
    let upper = line.to_ascii_uppercase();
    upper.contains("AES-128-ECB")
        || upper.contains("AES-256-ECB")
        || upper.contains("AES/ECB/")
}
