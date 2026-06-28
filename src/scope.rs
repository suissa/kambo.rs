use crate::models::EngagementContext;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use thiserror::Error;
use url::Url;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ScopeError {
    #[error("target `{0}` is outside the authorized engagement scope")]
    OutOfScope(String),
    #[error("target `{0}` is explicitly excluded from scope")]
    Excluded(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scope {
    pub targets: Vec<String>,
    pub exclusions: Vec<String>,
    pub context: EngagementContext,
    pub engagement_id: Option<String>,
    pub platform: Option<String>,
}

impl Scope {
    pub fn new(targets: Vec<String>, context: EngagementContext) -> Self {
        Self {
            targets,
            exclusions: Vec::new(),
            context,
            engagement_id: None,
            platform: None,
        }
    }

    pub fn validate(&self, candidate: &str) -> Result<(), ScopeError> {
        let normalized = normalize_target(candidate);
        if self
            .exclusions
            .iter()
            .any(|rule| matches_rule(rule, &normalized))
        {
            return Err(ScopeError::Excluded(candidate.to_owned()));
        }
        if self
            .targets
            .iter()
            .any(|rule| matches_rule(rule, &normalized))
        {
            Ok(())
        } else {
            Err(ScopeError::OutOfScope(candidate.to_owned()))
        }
    }
}

fn normalize_target(candidate: &str) -> String {
    if let Ok(url) = Url::parse(candidate) {
        if let Some(host) = url.host_str() {
            return host.trim_end_matches('.').to_ascii_lowercase();
        }
    }
    candidate.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn matches_rule(rule: &str, target: &str) -> bool {
    let rule = normalize_target(rule);
    if let (Ok(net), Ok(ip)) = (rule.parse::<IpNet>(), target.parse::<IpAddr>()) {
        return net.contains(&ip);
    }
    if let Some(suffix) = rule.strip_prefix("*.") {
        return target.ends_with(&format!(".{suffix}")) && target != suffix;
    }
    rule == target
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn validates_exact_wildcard_url_and_cidr() {
        let mut scope = Scope::new(
            vec![
                "example.com".into(),
                "*.example.com".into(),
                "10.0.0.0/24".into(),
            ],
            EngagementContext::Pentest,
        );
        scope.exclusions.push("admin.example.com".into());
        assert!(scope.validate("https://example.com/login").is_ok());
        assert!(scope.validate("api.example.com").is_ok());
        assert!(scope.validate("10.0.0.42").is_ok());
        assert_eq!(
            scope.validate("admin.example.com"),
            Err(ScopeError::Excluded("admin.example.com".into()))
        );
        assert!(matches!(
            scope.validate("evil.com"),
            Err(ScopeError::OutOfScope(_))
        ));
    }
}
