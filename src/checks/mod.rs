pub mod demo;

use crate::core::check::Check;

/// Varsayılan olarak çalışacak kontroller. v0.2'de header kontrolleri buraya eklenecek.
pub fn default_checks() -> Vec<Box<dyn Check>> {
    vec![Box::new(demo::DemoCheck)]
}
