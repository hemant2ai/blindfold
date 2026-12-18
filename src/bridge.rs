//! Capability-gated Windows & Android (adb/scrcpy) action bridge.

use std::process::Command;
use std::time::Instant;

use crate::killswitch::KillSwitch;
use crate::policy::{ActionKind, PolicyDecision, PolicyEngine};

pub fn dispatch_android_action(
    engine: &mut PolicyEngine,
    killswitch: &KillSwitch,
    package_or_window: &str,
    action: &ActionKind,
    dry_run: bool,
) -> Result<String, String> {
    if killswitch.is_tripped() {
        return Err("BLOCKED: double-Esc kill-switch is tripped".into());
    }
    match engine.evaluate(package_or_window, action, Instant::now()) {
        PolicyDecision::Deny(reason) => return Err(format!("BLOCKED: {}", reason)),
        PolicyDecision::Allow => {}
    }

    let args: Vec<String> = match action {
        ActionKind::Click { x, y } => vec!["shell".into(), "input".into(), "tap".into(), x.to_string(), y.to_string()],
        ActionKind::TypeText { text } => {
            let escaped = text.replace(' ', "%s");
            vec!["shell".into(), "input".into(), "text".into(), escaped]
        }
        ActionKind::Scroll { dy } => {
            let end_y = 800_i32.saturating_add(*dy).max(100);
            vec!["shell".into(), "input".into(), "swipe".into(), "500".into(), "800".into(), "500".into(), end_y.to_string()]
        }
        ActionKind::KeyCombo { keys } => vec!["shell".into(), "input".into(), "keyevent".into(), keys.clone()],
    };

    if dry_run {
        return Ok(format!("dry-run: adb {}", args.join(" ")));
    }

    let out = Command::new("adb")
        .args(&args)
        .output()
        .map_err(|e| format!("Failed to invoke adb: {}", e))?;
    if !out.status.success() {
        return Err(format!("adb failed: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(format!("executed: adb {}", args.join(" ")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::PolicyConfig;

    #[test]
    fn blocks_android_action_when_killswitch_tripped_or_window_denied() {
        let mut eng = PolicyEngine::new(PolicyConfig::default());
        let ks = KillSwitch::new(800);

        let ok = dispatch_android_action(&mut eng, &ks, "Chrome", &ActionKind::Click { x: 100, y: 200 }, true);
        assert_eq!(ok.unwrap(), "dry-run: adb shell input tap 100 200");

        let denied = dispatch_android_action(&mut eng, &ks, "Banking App", &ActionKind::Click { x: 100, y: 200 }, true);
        assert!(denied.is_err());

        ks.trip();
        let killed = dispatch_android_action(&mut eng, &ks, "Chrome", &ActionKind::Click { x: 100, y: 200 }, true);
        assert!(killed.is_err());
    }
}
