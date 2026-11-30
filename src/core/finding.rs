use std::fmt;

use serde::Serialize;

use crate::core::error::SentinelError;

/// Taranan hedef.
#[derive(Debug, Clone)]
pub struct Target {
    pub url: String,
}

impl Target {
    /// v0.1: sadece çok basit bir doğrulama. Gerçek URL doğrulama v0.2'de.
    pub fn parse(input: &str) -> Result<Self, SentinelError> {
        let input = input.trim();
        if input.starts_with("http://") || input.starts_with("https://") {
            Ok(Self {
                url: input.to_string(),
            })
        } else {
            Err(SentinelError::InvalidTarget(input.to_string()))
        }
    }
}

// Low/Medium/High v0.2'deki header kontrollerinde kullanılacak.
#[allow(dead_code)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Severity::Info => "BİLGİ",
            Severity::Low => "DÜŞÜK",
            Severity::Medium => "ORTA",
            Severity::High => "YÜKSEK",
        };
        write!(f, "{s}")
    }
}

/// Her bulgu üç soruyu yanıtlar: ne eksik (title), neden önemli (why), nasıl düzelir (fix).
#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub check: String,
    pub severity: Severity,
    pub title: String,
    pub why: String,
    pub fix: String,
}
