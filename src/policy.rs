//! Fail-closed window allowlist, action-rate, and secret-typing policy engine.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionKind {
    Click { x: u32, y: u32 },
    TypeText { text: String },
    KeyCombo { keys: String },
    Scroll { dy: i32 },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    Allow,
    Deny(String),
}

#[derive(Debug, Clone)]
pub struct PolicyConfig {
    pub allow_windows: Vec<String>,
    pub deny_windows: Vec<String>,
    pub max_actions_per_minute: usize,
    pub block_secret_typing: bool,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            allow_windows: vec!["Visual Studio Code".into(), "Chrome".into(), "Notepad".into()],
            deny_windows: vec![
                "1Password".into(),
                "Bitwarden".into(),
                "KeePass".into(),
                "Bank".into(),
                "PowerShell".into(),
                "Terminal".into(),
                "Settings".into(),
            ],
            max_actions_per_minute: 120,
            block_secret_typing: true,
        }
    }
}

pub struct PolicyEngine {
    pub cfg: PolicyConfig,
    recent_actions: VecDeque<Instant>,
}

impl PolicyEngine {
    pub fn new(cfg: PolicyConfig) -> Self {
        Self {
            cfg,
            recent_actions: VecDeque::new(),
        }
    }

    pub fn is_window_sensitive(&self, window_title: &str) -> bool {
        let lower = window_title.to_lowercase();
        self.cfg
            .deny_windows
            .iter()
            .any(|d| lower.contains(&d.to_lowercase()))
    }

    pub fn is_window_allowed(&self, window_title: &str) -> bool {
        if self.is_window_sensitive(window_title) {
            return false;
        }
        let lower = window_title.to_lowercase();
        self.cfg
            .allow_windows
            .iter()
            .any(|a| lower.contains(&a.to_lowercase()))
    }

    pub fn evaluate(&mut self, window_title: &str, action: &ActionKind, now: Instant) -> PolicyDecision {
        if self.is_window_sensitive(window_title) {
            return PolicyDecision::Deny(format!(
                "Window '{}' matches deny_windows policy",
                window_title
            ));
        }
        if !self.is_window_allowed(window_title) {
            return PolicyDecision::Deny(format!(
                "Window '{}' is not in allow_windows",
                window_title
            ));
        }

        if let ActionKind::TypeText { text } = action {
            if self.cfg.block_secret_typing && looks_like_secret(text) {
                return PolicyDecision::Deny("Blocked typing potential secret/OTP/token".into());
            }
        }

        let cutoff = now.checked_sub(Duration::from_secs(60)).unwrap_or(now);
        while let Some(&front) = self.recent_actions.front() {
            if front < cutoff {
                self.recent_actions.pop_front();
            } else {
                break;
            }
        }
        if self.recent_actions.len() >= self.cfg.max_actions_per_minute {
            return PolicyDecision::Deny(format!(
                "Rate limit exceeded: >= {} actions/min",
                self.cfg.max_actions_per_minute
            ));
        }
        self.recent_actions.push_back(now);
        PolicyDecision::Allow
    }
}

fn looks_like_secret(text: &str) -> bool {
    let t = text.trim();
    if t.starts_with("sk-") || t.starts_with("ghp_") || t.starts_with("AIza") {
        return true;
    }
    // 6-digit OTP or 16-digit card pattern
    if t.len() == 6 && t.chars().all(|c| c.is_ascii_digit()) {
        return true;
    }
    let digits: usize = t.chars().filter(|c| c.is_ascii_digit()).count();
    digits >= 13 && digits <= 19 && t.chars().all(|c| c.is_ascii_digit() || c == '-' || c == ' ')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_window_allowlist_and_denylist() {
        let mut eng = PolicyEngine::new(PolicyConfig::default());
        let now = Instant::now();
        assert_eq!(
            eng.evaluate("main.rs - Visual Studio Code", &ActionKind::Click { x: 10, y: 20 }, now),
            PolicyDecision::Allow
        );
        assert!(matches!(
            eng.evaluate("1Password Vault", &ActionKind::Click { x: 10, y: 20 }, now),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            eng.evaluate("Unknown App", &ActionKind::Click { x: 10, y: 20 }, now),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn blocks_secret_typing_and_rate_overflow() {
        let mut cfg = PolicyConfig::default();
        cfg.max_actions_per_minute = 2;
        let mut eng = PolicyEngine::new(cfg);
        let now = Instant::now();
        assert!(matches!(
            eng.evaluate("Chrome", &ActionKind::TypeText { text: "482910".into() }, now),
            PolicyDecision::Deny(_)
        ));
        assert_eq!(
            eng.evaluate("Chrome", &ActionKind::Click { x: 1, y: 1 }, now),
            PolicyDecision::Allow
        );
        assert_eq!(
            eng.evaluate("Chrome", &ActionKind::Click { x: 2, y: 2 }, now),
            PolicyDecision::Allow
        );
        assert!(matches!(
            eng.evaluate("Chrome", &ActionKind::Click { x: 3, y: 3 }, now),
            PolicyDecision::Deny(_)
        ));
    }
}
