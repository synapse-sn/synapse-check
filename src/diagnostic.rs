//! 진단 메시지(Diagnostic), 심각도(Severity), 위치(Span) 모델

use std::path::PathBuf;

use crate::config::RuleCategory;

/// 진단 심각도
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    Info,
    Warning,
    Error,
}

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }

    pub fn sarif_level(&self) -> &'static str {
        match self {
            Severity::Info => "note",
            Severity::Warning => "warning",
            Severity::Error => "error",
        }
    }
}

/// 소스 코드 위치 (1-based 줄·열)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Span {
    pub line: usize,
    pub col: usize,
}

impl Span {
    pub fn new(line: usize, col: usize) -> Self {
        Self {
            line: line.max(1),
            col: col.max(1),
        }
    }
}

/// 단일 진단 항목
#[derive(Debug, Clone)]
pub struct Diagnostic {
    pub rule_id: String,
    pub category: RuleCategory,
    pub severity: Severity,
    pub file: PathBuf,
    pub span: Span,
    pub message: String,
    pub hint: Option<String>,
    pub snippet: Option<String>,
}

impl Diagnostic {
    pub fn new(
        rule_id: impl Into<String>,
        category: RuleCategory,
        severity: Severity,
        file: impl Into<PathBuf>,
        span: Span,
        message: impl Into<String>,
    ) -> Self {
        Self {
            rule_id: rule_id.into(),
            category,
            severity,
            file: file.into(),
            span,
            message: message.into(),
            hint: None,
            snippet: None,
        }
    }

    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn with_snippet(mut self, snippet: impl Into<String>) -> Self {
        self.snippet = Some(snippet.into());
        self
    }
}

/// 소스 텍스트에서 특정 1-based 줄의 스니펫을 추출
pub fn extract_line_snippet(content: &str, line_1based: usize) -> Option<String> {
    if line_1based == 0 {
        return None;
    }
    content
        .lines()
        .nth(line_1based - 1)
        .map(|s| s.trim_end().to_string())
}
