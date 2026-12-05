//! The installation health check (PHP's `HealthReport` / `HealthCheck`).

use serde::Serialize;

use crate::canonical::Jv;
use crate::enums::HealthStatus;
use crate::support::php_json;

/// One check of the installation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthCheck {
    /// `configuration`, `signing_keys`, `app_key`, `tables`, `models`, `anchors`,
    /// `checkpoints`, `schedule`, `retired_keys`, `stores` or `key_envelopes`.
    pub name: String,
    /// The verdict.
    pub status: HealthStatus,
    /// What was found (never key material, key ids or labels).
    pub message: String,
}

impl HealthCheck {
    /// A check.
    pub fn new(name: impl Into<String>, status: HealthStatus, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            status,
            message: message.into(),
        }
    }
}

/// The installation health report (`sentinel:check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthReport {
    /// Every check, in order.
    pub checks: Vec<HealthCheck>,
}

impl HealthReport {
    /// Whether any check failed.
    pub fn failed(&self) -> bool {
        self.checks.iter().any(|check| check.status == HealthStatus::Failure)
    }

    /// The checks that warn.
    pub fn warnings(&self) -> Vec<&HealthCheck> {
        self.checks
            .iter()
            .filter(|check| check.status == HealthStatus::Warning)
            .collect()
    }

    /// `sentinel:check --json`: the report with `failed` as the command decided it (`--strict`
    /// fails on a warning too), encoded as PHP's `json_encode(…, JSON_PRETTY_PRINT |
    /// JSON_UNESCAPED_SLASHES)`.
    pub fn to_json(&self, strict: bool) -> String {
        let failed = self.failed() || (strict && !self.warnings().is_empty());
        let checks = self
            .checks
            .iter()
            .map(|check| {
                Jv::Object(vec![
                    ("name".to_owned(), Jv::str(&check.name)),
                    ("status".to_owned(), Jv::str(check.status.as_str())),
                    ("message".to_owned(), Jv::str(&check.message)),
                ])
            })
            .collect();
        php_json::pretty(&Jv::Object(vec![
            ("failed".to_owned(), Jv::Bool(failed)),
            ("checks".to_owned(), Jv::List(checks)),
        ]))
    }
}
