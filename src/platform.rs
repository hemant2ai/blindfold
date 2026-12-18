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

/// Query focused app/window via `adb shell dumpsys window`.
pub fn get_android_focused_window() -> Result<String, String> {
    let out = Command::new("adb")
        .args(["shell", "dumpsys", "window", "windows"])
        .output()
        .map_err(|e| format!("Failed to invoke adb: {}", e))?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    for line in stdout.lines() {
        if line.contains("mCurrentFocus") || line.contains("mFocusedApp") {
            return Ok(line.trim().to_string());
        }
    }
    Ok("Unknown".into())
}
