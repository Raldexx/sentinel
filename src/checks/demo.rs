use crate::core::{
    check::Check,
    error::SentinelError,
    finding::{Finding, Severity, Target},
};

/// Sahte kontrol: Check trait'inin uçtan uca çalıştığını gösterir.
/// Gerçek kontroller gelince silinecek.
pub struct DemoCheck;

impl Check for DemoCheck {
    fn name(&self) -> &'static str {
        "demo"
    }

    fn run(&self, target: &Target) -> Result<Vec<Finding>, SentinelError> {
        Ok(vec![Finding {
            check: self.name().to_string(),
            severity: Severity::Info,
            title: format!("Demo bulgu: {} için iskelet çalışıyor", target.url),
            why: "Bu bir test bulgusudur; Check trait'i ve Finding modeli uçtan uca çalışıyor."
                .to_string(),
            fix: "Yapman gereken bir şey yok. v0.2'de gerçek kontroller gelecek.".to_string(),
        }])
    }
}
