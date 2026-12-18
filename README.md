# blindfold

`blindfold` is a small Rust policy-checking and manual BMP-redaction utility. It is not a production security boundary or a complete computer-use runtime.

## Build and run

Requires a Rust toolchain with Cargo.

```sh
cargo build
cargo test
cargo run -- check Chrome click 100
cargo run -- check 1Password type example
cargo run -- active-window
cargo run -- redact-demo
cargo run -- redact-bmp in.bmp out.bmp 10 10 120 40
```

`check` evaluates the exact window label supplied on the command line; it does not verify that label against the operating system. `active-window` reads the current Windows foreground title and passes that title to the policy engine. Because matching is exact, dynamic window titles may be denied unless configured as an exact label. The CLI policy check does not inject input.

There is no config file or CLI policy override. Library users can construct `PolicyConfig` directly. Defaults allow the exact labels `Visual Studio Code`, `Chrome`, and `Notepad`, plus Chrome/Edge package IDs (`com.android.chrome`, `com.google.android.apps.chrome`, `com.microsoft.emmx`). Exact deny labels include `1Password`, `Bitwarden`, `KeePass`, `Bank`, `PowerShell`, `Terminal`, `Settings`, `com.agilebits.onepassword`, `com.x8bit.bitwarden`, `com.android.settings`, and `com.termux`. Deny rules take precedence; all other labels are denied.

## MCP stdio server

Run `blindfold mcp` as a line-delimited JSON-RPC 2.0 stdio server. It implements MCP initialization, `ping`, `tools/list`, and `tools/call`. The exposed tools are:

- `policy_check`: evaluate a caller-supplied label and typed action. Its result is explicitly advisory (`POLICY_ACCEPTED_UNVERIFIED_IDENTITY` or `POLICY_DENIED`); it does not verify the label, execute the action, or consume the action-rate budget.
- `trip_killswitch`: trip the current process's one-way kill switch.
- `killswitch_status`: report the current process's kill-switch state.

There is deliberately no remote reset tool. The kill switch is process state; this repository does not install a global keyboard hook or hardware switch, so double-Escape is not detected automatically. MCP does not expose action execution.

## Android action bridge

The Rust library's `dispatch_android_action` is the only implemented `adb shell input` path. It validates the action, queries `adb shell dumpsys window windows` for `mCurrentFocus`, parses the foreground package, requires it to exactly match the caller's expected package, and then applies policy before dispatch. Query errors, unparseable identities, and mismatches fail closed. For example, an allowed Chrome package can be specified as `com.android.chrome`.

This package check depends on the connected device's Android `dumpsys` output and is not atomic with the later input command: the foreground app could change after verification and before ADB acts. It is not an OS-level security guarantee. The bridge has unit tests using an injected query/command runner; tests do not require a physical device. No MCP tool invokes this bridge.

## Implemented scope and limitations

- Exact, case-insensitive window/package-label allow/deny policy with deny precedence, a per-minute action-attempt cap, action-value validation, and heuristic blocks for several obvious secret formats. Advisory policy checks and dry runs do not consume the cap; the Android dispatcher records an attempt when it authorizes execution. Secret detection is incomplete and can have false positives or false negatives.
- In-memory RGBA region redaction and bounded uncompressed 32-bit BMP read/write. BMP dimensions and data bounds are validated; frames are limited to 256 MiB. Redaction regions are supplied manually; there is no capture pipeline or automatic PII detection.
- Windows foreground-title query and Android `adb` package query are best-effort platform integrations. The Windows title is not a verified application identity.
- The Android bridge supports a constrained set of adb input actions. It is not a general desktop automation API, and it does not provide DXGI capture, OCR, scrcpy decoding, or a keyboard hook.

Run the checks used by CI with:

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets
```
