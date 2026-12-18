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
            allow_windows: vec![
                "Visual Studio Code".into(),
                "Chrome".into(),
                "Notepad".into(),
                "com.android.chrome".into(),
                "com.google.android.apps.chrome".into(),
                "com.microsoft.emmx".into(),
            ],
            deny_windows: vec![
                "1Password".into(),
                "Bitwarden".into(),
                "KeePass".into(),
                "Bank".into(),
                "PowerShell".into(),
                "Terminal".into(),
                "Settings".into(),
                "com.agilebits.onepassword".into(),
                "com.x8bit.bitwarden".into(),
                "com.android.settings".into(),
                "com.termux".into(),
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
        self.cfg
            .deny_windows
            .iter()
            .any(|deny| window_title.eq_ignore_ascii_case(deny))
    }

    pub fn is_window_allowed(&self, window_title: &str) -> bool {
        if self.is_window_sensitive(window_title) {
            return false;
        }
        self.cfg
            .allow_windows
            .iter()
            .any(|allowed| window_title.eq_ignore_ascii_case(allowed))
    }

    pub fn evaluate_policy(&self, window_title: &str, action: &ActionKind) -> PolicyDecision {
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
        if let Err(reason) = validate_action(action) {
            return PolicyDecision::Deny(reason);
        }

        if let ActionKind::TypeText { text } = action {
            if self.cfg.block_secret_typing && looks_like_secret(text) {
                return PolicyDecision::Deny("Blocked typing potential secret/OTP/token".into());
            }
        }

        PolicyDecision::Allow
    }

    /// Evaluate an action and consume one rate-limit slot for an execution attempt.
    pub fn authorize_action(
        &mut self,
        window_title: &str,
        action: &ActionKind,
        now: Instant,
    ) -> PolicyDecision {
        if let PolicyDecision::Deny(reason) = self.evaluate_policy(window_title, action) {
            return PolicyDecision::Deny(reason);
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

/// Validate action values before they can be passed to adb.
pub fn validate_action(action: &ActionKind) -> Result<(), String> {
    match action {
        ActionKind::Click { x, y } if *x > 100_000 || *y > 100_000 => {
            Err("Click coordinates exceed the supported 100000-pixel limit".into())
        }
        ActionKind::TypeText { text } => {
            if text.len() > 4096 {
                return Err("Typed text exceeds the 4096-byte limit".into());
            }
            if !text.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(
                        character,
                        ' ' | '.' | ',' | '@' | ':' | '+' | '-' | '_' | '/'
                    )
            }) {
                return Err(
                    "Typed text contains characters unsupported by the safe adb text path".into(),
                );
            }
            Ok(())
        }
        ActionKind::KeyCombo { keys } => {
            const SAFE_KEYS: &[&str] = &[
                "3",
                "4",
                "19",
                "20",
                "21",
                "22",
                "23",
                "61",
                "66",
                "67",
                "111",
                "KEYCODE_HOME",
                "KEYCODE_BACK",
                "KEYCODE_DPAD_UP",
                "KEYCODE_DPAD_DOWN",
                "KEYCODE_DPAD_LEFT",
                "KEYCODE_DPAD_RIGHT",
                "KEYCODE_DPAD_CENTER",
                "KEYCODE_TAB",
                "KEYCODE_ENTER",
                "KEYCODE_DEL",
                "KEYCODE_ESCAPE",
            ];
            if SAFE_KEYS.iter().any(|key| keys.eq_ignore_ascii_case(key)) {
                Ok(())
            } else {
                Err("Key event is not in the safe keyevent allowlist".into())
            }
        }
        ActionKind::Scroll { dy } if !(-1000..=1000).contains(dy) => {
            Err("Scroll distance must be between -1000 and 1000".into())
        }
        ActionKind::Click { .. } | ActionKind::Scroll { .. } => Ok(()),
    }
}

fn looks_like_secret(text: &str) -> bool {
    let t = text.trim();
    let lower = t.to_ascii_lowercase();
    if [
        "sk-",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "aiza",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
    {
        return true;
    }
    let assignment = lower.replace(' ', "");
    if [
        "password=",
        "password:",
        "passwd=",
        "passwd:",
        "secret=",
        "secret:",
        "api_key=",
        "api_key:",
        "apikey=",
        "apikey:",
        "access_key=",
        "access_key:",
        "token=",
        "token:",
        "authorization:",
        "bearer",
    ]
    .iter()
    .any(|marker| assignment.contains(marker))
    {
        return true;
    }
    let jwt_parts: Vec<&str> = t.split('.').collect();
    if jwt_parts.len() == 3
        && jwt_parts
            .iter()
            .all(|part| part.len() >= 8 && part.chars().all(is_base64url))
    {
        return true;
    }
    let otp_digits: String = t
        .chars()
        .filter(|character| character.is_ascii_digit())
        .collect();
    if otp_digits.len() == 6
        && t.chars()
            .all(|character| character.is_ascii_digit() || matches!(character, ' ' | '-'))
    {
        return true;
    }
    let digits: usize = t.chars().filter(|c| c.is_ascii_digit()).count();
    if (13..=19).contains(&digits)
        && t.chars()
            .all(|c| c.is_ascii_digit() || c == '-' || c == ' ')
    {
        return true;
    }
    t.len() == 20
        && t.starts_with("AKIA")
        && t.chars().all(|character| character.is_ascii_alphanumeric())
}

fn is_base64url(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '=')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_window_allowlist_and_denylist() {
        let eng = PolicyEngine::new(PolicyConfig::default());
        assert_eq!(
            eng.evaluate_policy("Visual Studio Code", &ActionKind::Click { x: 10, y: 20 }),
            PolicyDecision::Allow
        );
        assert!(matches!(
            eng.evaluate_policy("1Password", &ActionKind::Click { x: 10, y: 20 }),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            eng.evaluate_policy("Unknown App", &ActionKind::Click { x: 10, y: 20 }),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn blocks_secret_typing_and_rate_overflow() {
        let cfg = PolicyConfig {
            max_actions_per_minute: 2,
            ..PolicyConfig::default()
        };
        let mut eng = PolicyEngine::new(cfg);
        let now = Instant::now();
        assert!(matches!(
            eng.evaluate_policy(
                "Chrome",
                &ActionKind::TypeText {
                    text: "482910".into()
                }
            ),
            PolicyDecision::Deny(_)
        ));
        assert_eq!(
            eng.authorize_action("Chrome", &ActionKind::Click { x: 1, y: 1 }, now),
            PolicyDecision::Allow
        );
        assert_eq!(
            eng.authorize_action("Chrome", &ActionKind::Click { x: 2, y: 2 }, now),
            PolicyDecision::Allow
        );
        assert!(matches!(
            eng.authorize_action("Chrome", &ActionKind::Click { x: 3, y: 3 }, now),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn window_matching_is_exact_case_insensitive_and_deny_takes_precedence() {
        let mut cfg = PolicyConfig::default();
        cfg.allow_windows.push("Bank".into());
        let eng = PolicyEngine::new(cfg);
        assert!(matches!(
            eng.evaluate_policy("Chrome - Account", &ActionKind::Click { x: 1, y: 1 }),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            eng.evaluate_policy("Bank", &ActionKind::Click { x: 1, y: 1 }),
            PolicyDecision::Deny(_)
        ));
        assert_eq!(
            eng.evaluate_policy("cHrOmE", &ActionKind::Click { x: 1, y: 1 }),
            PolicyDecision::Allow
        );
    }

    #[test]
    fn validates_typed_actions_and_detects_obvious_secret_formats() {
        let eng = PolicyEngine::new(PolicyConfig::default());
        for secret in [
            "ghp_abcdefghijklmnopqrstuvwxyz123456",
            "password=not-for-chat",
            "482 910",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature123",
        ] {
            assert!(matches!(
                eng.evaluate_policy(
                    "Chrome",
                    &ActionKind::TypeText {
                        text: secret.into()
                    }
                ),
                PolicyDecision::Deny(_)
            ));
        }
        assert!(matches!(
            eng.evaluate_policy(
                "Chrome",
                &ActionKind::KeyCombo {
                    keys: "HOME; reboot".into()
                }
            ),
            PolicyDecision::Deny(_)
        ));
        assert!(matches!(
            eng.evaluate_policy(
                "Chrome",
                &ActionKind::TypeText {
                    text: "hello; reboot".into()
                }
            ),
            PolicyDecision::Deny(_)
        ));
    }

    #[test]
    fn advisory_evaluation_does_not_consume_execution_rate_budget() {
        let cfg = PolicyConfig {
            max_actions_per_minute: 1,
            ..PolicyConfig::default()
        };
        let mut engine = PolicyEngine::new(cfg);
        let action = ActionKind::Click { x: 1, y: 1 };
        let now = Instant::now();

        for _ in 0..5 {
            assert_eq!(
                engine.evaluate_policy("Chrome", &action),
                PolicyDecision::Allow
            );
        }
        assert_eq!(
            engine.authorize_action("Chrome", &action, now),
            PolicyDecision::Allow
        );
        assert!(matches!(
            engine.authorize_action("Chrome", &action, now),
            PolicyDecision::Deny(reason) if reason.contains("Rate limit")
        ));
    }
}
