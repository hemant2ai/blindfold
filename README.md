# `blindfold` — Capability-Gated Computer-Use Safety Runtime (Rust)

An open-source Rust safety layer for live desktop & Android (`adb`/`scrcpy`) computer-use agents—designed to close the trust gap in OpenAI Skydive-style high-speed UI agents.

---

## Core Safety Primitives (v0.1.0)
1. **Window Allowlist & Denylist (`src/policy.rs`):** Fail-closed enforcement restricting UI actions to approved apps (`Visual Studio Code`, `Chrome`, `Notepad`), blocking sensitive titles (`1Password`, `Bitwarden`, `Bank`, `PowerShell`, `Terminal`, `Settings`), blocking secret/OTP typing, and enforcing per-minute click rate limits.
2. **On-Device Frame PII Redactor (`src/redact.rs`):** Blacks out sensitive RGBA regions (or full-screen blacks out denied windows) in memory **before** frames leave your machine.
3. **Double-Esc Hardware Kill-Switch (`src/killswitch.rs`):** Two `Escape` presses within 800ms permanently halt all UI injection via an `AtomicBool`.
4. **Android `adb` / `scrcpy` & MCP Bridge (`src/bridge.rs`, `src/main.rs`):** Capability-gated `adb shell input` dispatcher (with `--dry-run` / `mcp` stdio JSON-RPC server).

## Quick Start

```bash
cargo test
cargo run -- check "Chrome" click 100
cargo run -- check "1Password Vault" click 100   # blocked
cargo run -- active-window                       # live Windows foreground check
cargo run -- redact-bmp in.bmp out.bmp 10 10 120 40
cargo run -- redact-demo
```

## Honest Scope (v0.2.0)
- **Implemented & tested:** Policy engine (window allowlist/denylist, secret-typing guard, rate cap), RGBA & 32-bit `.bmp` frame region redaction, live Windows foreground window policy check (`active-window`), double-Esc kill-switch state machine, `mcp` stdio JSON-RPC server, and capability-gated `adb` dry-run/dispatch.
- **Not yet implemented:** Native Windows DXGI Desktop Duplication capture loop, live `scrcpy` H.264 stream decoder, and OCR-based automatic PII bounding-box detection.
