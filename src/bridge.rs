//! Policy-gated Android adb action bridge.

use std::process::Command;
use std::time::Instant;

use crate::killswitch::KillSwitch;
use crate::platform::get_android_foreground_package;
use crate::policy::{validate_action, ActionKind, PolicyDecision, PolicyEngine};

pub fn dispatch_android_action(
    engine: &mut PolicyEngine,
    killswitch: &KillSwitch,
    expected_package: &str,
    action: &ActionKind,
    dry_run: bool,
) -> Result<String, String> {
    dispatch_android_action_with(
        engine,
        killswitch,
        expected_package,
        action,
        dry_run,
        get_android_foreground_package,
        |args| {
            let out = Command::new("adb")
                .args(args)
                .output()
                .map_err(|error| format!("Failed to invoke adb: {error}"))?;
            if !out.status.success() {
                return Err(format!(
                    "adb failed: {}",
                    String::from_utf8_lossy(&out.stderr)
                ));
            }
            Ok(())
        },
    )
}

fn dispatch_android_action_with<Q, E>(
    engine: &mut PolicyEngine,
    killswitch: &KillSwitch,
    expected_package: &str,
    action: &ActionKind,
    dry_run: bool,
    query_foreground: Q,
    execute: E,
) -> Result<String, String>
where
    Q: FnMut() -> Result<String, String>,
    E: FnOnce(&[String]) -> Result<(), String>,
{
    if killswitch.is_tripped() {
        return Err("BLOCKED: process kill-switch is tripped".into());
    }
    validate_action(action).map_err(|reason| format!("BLOCKED: {reason}"))?;

    let args = adb_arguments(action);
    let mut query_foreground = query_foreground;
    let actual_package = query_foreground().map_err(|error| {
        format!("BLOCKED: unable to verify Android foreground package: {error}")
    })?;
    if actual_package != expected_package {
        return Err(format!(
            "BLOCKED: Android foreground package mismatch (expected '{}', observed '{}')",
            expected_package, actual_package
        ));
    }
    if killswitch.is_tripped() {
        return Err("BLOCKED: process kill-switch is tripped".into());
    }

    if dry_run {
        if let PolicyDecision::Deny(reason) = engine.evaluate_policy(&actual_package, action) {
            return Err(format!("BLOCKED: {reason}"));
        }
        return Ok(format!("dry-run: adb {}", args.join(" ")));
    }
    if let PolicyDecision::Deny(reason) = engine.evaluate_policy(&actual_package, action) {
        return Err(format!("BLOCKED: {reason}"));
    }

    let confirmed_package = query_foreground().map_err(|error| {
        format!("BLOCKED: unable to re-verify Android foreground package: {error}")
    })?;
    if confirmed_package != actual_package || confirmed_package != expected_package {
        return Err(format!(
            "BLOCKED: Android foreground package changed before execution (initial '{}', confirmed '{}')",
            actual_package, confirmed_package
        ));
    }
    if killswitch.is_tripped() {
        return Err("BLOCKED: process kill-switch is tripped".into());
    }

    match engine.authorize_action(&confirmed_package, action, Instant::now()) {
        PolicyDecision::Deny(reason) => return Err(format!("BLOCKED: {reason}")),
        PolicyDecision::Allow => {}
    }
    execute(&args)?;
    Ok(format!("executed: adb {}", args.join(" ")))
}

fn adb_arguments(action: &ActionKind) -> Vec<String> {
    match action {
        ActionKind::Click { x, y } => {
            vec![
                "shell".into(),
                "input".into(),
                "tap".into(),
                x.to_string(),
                y.to_string(),
            ]
        }
        ActionKind::TypeText { text } => {
            let escaped = text.replace(' ', "%s");
            vec!["shell".into(), "input".into(), "text".into(), escaped]
        }
        ActionKind::Scroll { dy } => {
            let end_y = 800_i32.saturating_add(*dy).max(100);
            vec![
                "shell".into(),
                "input".into(),
                "swipe".into(),
                "500".into(),
                "800".into(),
                "500".into(),
                end_y.to_string(),
            ]
        }
        ActionKind::KeyCombo { keys } => {
            vec![
                "shell".into(),
                "input".into(),
                "keyevent".into(),
                keys.clone(),
            ]
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyConfig;
    use std::cell::Cell;

    #[test]
    fn verifies_foreground_package_and_blocks_killswitch_or_denied_package() {
        let mut eng = PolicyEngine::new(PolicyConfig::default());
        let ks = KillSwitch::new(800);

        let ok = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            true,
            || Ok("com.android.chrome".into()),
            |_| panic!("dry-run must not execute adb"),
        );
        assert_eq!(ok.unwrap(), "dry-run: adb shell input tap 100 200");

        let denied = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.termux",
            &ActionKind::Click { x: 100, y: 200 },
            true,
            || Ok("com.termux".into()),
            |_| panic!("dry-run must not execute adb"),
        );
        assert!(denied.is_err());

        let mismatch = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            true,
            || Ok("com.termux".into()),
            |_| panic!("mismatch must not execute adb"),
        );
        assert!(mismatch.unwrap_err().contains("package mismatch"));

        let query_failure = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            true,
            || Err("device unavailable".into()),
            |_| panic!("query failure must not execute adb"),
        );
        assert!(query_failure.unwrap_err().contains("unable to verify"));

        let tripped_during_query = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            false,
            || {
                ks.trip();
                Ok("com.android.chrome".into())
            },
            |_| panic!("newly tripped switch must block adb"),
        );
        assert!(tripped_during_query.unwrap_err().contains("kill-switch"));
        let fresh_switch = KillSwitch::new(800);

        let queried = Cell::new(false);
        let result = dispatch_android_action_with(
            &mut eng,
            &fresh_switch,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            false,
            || {
                queried.set(true);
                Ok("com.android.chrome".into())
            },
            |args| {
                assert!(queried.get(), "foreground must be checked before adb");
                assert_eq!(args[3], "100");
                Err("simulated adb failure".into())
            },
        );
        assert_eq!(result.unwrap_err(), "simulated adb failure");

        let query_count = Cell::new(0);
        let changed_foreground = dispatch_android_action_with(
            &mut eng,
            &fresh_switch,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            false,
            || {
                let count = query_count.get();
                query_count.set(count + 1);
                Ok(if count == 0 {
                    "com.android.chrome"
                } else {
                    "com.termux"
                }
                .into())
            },
            |_| panic!("changed foreground must block adb"),
        );
        assert!(changed_foreground
            .unwrap_err()
            .contains("changed before execution"));
        assert_eq!(query_count.get(), 2);

        let query_count = Cell::new(0);
        let failed_reverification = dispatch_android_action_with(
            &mut eng,
            &fresh_switch,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            false,
            || {
                let count = query_count.get();
                query_count.set(count + 1);
                if count == 0 {
                    Ok("com.android.chrome".into())
                } else {
                    Err("device query failed".into())
                }
            },
            |_| panic!("failed re-verification must block adb"),
        );
        assert!(failed_reverification
            .unwrap_err()
            .contains("unable to re-verify"));
        assert_eq!(query_count.get(), 2);

        fresh_switch.trip();
        let killed = dispatch_android_action_with(
            &mut eng,
            &fresh_switch,
            "com.android.chrome",
            &ActionKind::Click { x: 100, y: 200 },
            true,
            || panic!("tripped switch should block before querying adb"),
            |_| panic!("tripped switch must not execute adb"),
        );
        assert!(killed.is_err());
    }

    #[test]
    fn rejects_unsafe_key_events_before_querying_foreground() {
        let mut eng = PolicyEngine::new(PolicyConfig::default());
        let ks = KillSwitch::new(800);
        let result = dispatch_android_action_with(
            &mut eng,
            &ks,
            "com.android.chrome",
            &ActionKind::KeyCombo {
                keys: "HOME; reboot".into(),
            },
            true,
            || panic!("invalid action should fail before querying adb"),
            |_| panic!("invalid action must not execute adb"),
        );
        assert!(result.unwrap_err().contains("not in the safe keyevent"));
    }

    #[test]
    fn dry_runs_do_not_consume_quota_but_execution_attempts_do() {
        let cfg = PolicyConfig {
            max_actions_per_minute: 1,
            ..PolicyConfig::default()
        };
        let mut engine = PolicyEngine::new(cfg);
        let killswitch = KillSwitch::new(800);
        let action = ActionKind::Click { x: 5, y: 7 };

        for _ in 0..3 {
            assert!(dispatch_android_action_with(
                &mut engine,
                &killswitch,
                "com.android.chrome",
                &action,
                true,
                || Ok("com.android.chrome".into()),
                |_| panic!("dry-run must not invoke adb"),
            )
            .is_ok());
        }

        let failed_attempt = dispatch_android_action_with(
            &mut engine,
            &killswitch,
            "com.android.chrome",
            &action,
            false,
            || Ok("com.android.chrome".into()),
            |_| Err("adb unavailable".into()),
        );
        assert_eq!(failed_attempt.unwrap_err(), "adb unavailable");

        let mut executed_again = false;
        let rate_limited = dispatch_android_action_with(
            &mut engine,
            &killswitch,
            "com.android.chrome",
            &action,
            false,
            || Ok("com.android.chrome".into()),
            |_| {
                executed_again = true;
                Ok(())
            },
        );
        assert!(rate_limited.unwrap_err().contains("Rate limit"));
        assert!(!executed_again);
    }
}
