use thiserror::Error;

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("geçersiz hedef '{0}': adres http:// veya https:// ile başlamalı")]
    InvalidTarget(String),

    // v0.1'de sadece testlerde kullanılıyor; gerçek kontroller v0.2'de gelince kullanılacak.
    #[allow(dead_code)]
    #[error("'{check}' kontrolü başarısız oldu: {reason}")]
    CheckFailed { check: String, reason: String },
}
