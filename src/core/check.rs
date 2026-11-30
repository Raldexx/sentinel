use crate::core::{
    error::SentinelError,
    finding::{Finding, Target},
};

/// Her güvenlik kontrolünün uyduğu ortak arayüz.
/// Motor kontrolün içini bilmez; sadece `run` çağırır.
pub trait Check {
    fn name(&self) -> &'static str;
    fn run(&self, target: &Target) -> Result<Vec<Finding>, SentinelError>;
}
