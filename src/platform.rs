//! Platform foreground window inspection for Windows and Android (adb).

use std::process::Command;

/// Query the current foreground window title on Windows (returns Err on unsupported OS).
pub fn get_windows_foreground_title() -> Result<String, String> {
    if !cfg!(windows) {
        return Err("Windows foreground window query only supported on Windows".into());
    }
    let ps = r#"
Add-Type @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public class Win32FG {
  [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
}
"@
$h = [Win32FG]::GetForegroundWindow()
$sb = New-Object System.Text.StringBuilder 512
[void][Win32FG]::GetWindowText($h, $sb, 512)
$sb.ToString()
"#;
    let out = Command::new("powershell")
        .args(["-NoProfile", "-Command", ps])
        .output()
        .map_err(|e| format!("Failed to invoke powershell: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Query the foreground Android package via `adb shell dumpsys window`.
pub fn get_android_foreground_package() -> Result<String, String> {
    let out = Command::new("adb")
        .args(["shell", "dumpsys", "window", "windows"])
        .output()
        .map_err(|e| format!("Failed to invoke adb: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    parse_android_focused_package(&String::from_utf8_lossy(&out.stdout))
}

/// Parse the package identity from the `mCurrentFocus` entry in dumpsys output.
pub fn parse_android_focused_package(output: &str) -> Result<String, String> {
    let line = output
        .lines()
        .find(|line| line.contains("mCurrentFocus"))
        .ok_or_else(|| "adb output did not contain mCurrentFocus".to_string())?;
    for token in line.split_whitespace() {
        let Some((candidate, _activity)) = token.split_once('/') else {
            continue;
        };
        let package = candidate.trim_matches(|character: char| {
            !character.is_ascii_alphanumeric() && character != '.' && character != '_'
        });
        if package.contains('.')
            && package.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '.' | '_')
            })
            && package
                .chars()
                .next()
                .is_some_and(|character| character.is_ascii_alphabetic())
        {
            return Ok(package.to_string());
        }
    }
    Err("could not parse a package identity from mCurrentFocus".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_android_foreground_package_and_fails_closed() {
        let output =
            "mCurrentFocus=Window{a1b2 u0 com.android.chrome/com.google.android.apps.chrome.Main}";
        assert_eq!(
            parse_android_focused_package(output).unwrap(),
            "com.android.chrome"
        );
        assert!(parse_android_focused_package("mCurrentFocus=null").is_err());
        assert!(parse_android_focused_package("mFocusedApp=some.package/.Main").is_err());
    }
}
