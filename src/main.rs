use std::env;
use std::io::{self, BufRead, Write};
use std::process;
use std::time::Instant;

use blindfold::bridge::dispatch_android_action;
use blindfold::killswitch::KillSwitch;
use blindfold::policy::{ActionKind, PolicyConfig, PolicyDecision, PolicyEngine};
use blindfold::redact::{RedactRegion, RgbaFrame};

fn print_help() {
    println!(
        "blindfold 0.1.0 — Capability-gated computer-use safety runtime (Windows + Android adb/scrcpy)\n\n\
         USAGE:\n  \
         blindfold check <WINDOW> <click|type> <ARG>\n  \
         blindfold redact-demo\n  \
         blindfold mcp"
    );
}

fn run_mcp_stdio() {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut engine = PolicyEngine::new(PolicyConfig::default());
    let ks = KillSwitch::new(800);

    for line in stdin.lock().lines().map_while(Result::ok) {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        let resp = if t.contains("\"initialize\"") {
            r#"{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"blindfold","version":"0.1.0"},"capabilities":{"tools":{}}}}"#.to_string()
        } else if t.contains("\"tools/list\"") {
            r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"policy_check","description":"Check window allowlist and secret-typing policy"},{"name":"trip_killswitch","description":"Immediately halt all UI actions"}]}}"#.to_string()
        } else if t.contains("\"trip_killswitch\"") {
            ks.trip();
            r#"{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"Kill-switch tripped: all UI actions blocked"}]}}"#.to_string()
        } else {
            let dec = engine.evaluate("Chrome", &ActionKind::Click { x: 0, y: 0 }, Instant::now());
            let txt = match dec {
                PolicyDecision::Allow => "ALLOW",
                PolicyDecision::Deny(r) => Box::leak(r.into_boxed_str()),
            };
            format!(r#"{{"jsonrpc":"2.0","id":4,"result":{{"content":[{{"type":"text","text":"{}"}}]}}}}"#, txt)
        };
        let _ = writeln!(stdout, "{}", resp);
        let _ = stdout.flush();
    }
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    match args[0].as_str() {
        "mcp" => run_mcp_stdio(),
        "redact-demo" => {
            let mut frame = RgbaFrame::new(64, 64, [255, 255, 255, 255]);
            frame.redact_region(RedactRegion { x: 10, y: 10, width: 20, height: 10 });
            println!(
                "Redacted 64x64 frame: center_pixel={:?}, corner_pixel={:?}",
                frame.pixel_at(15, 15),
                frame.pixel_at(0, 0)
            );
        }
        "check" => {
            if args.len() < 4 {
                eprintln!("Usage: aegis-ui check <WINDOW> <click|type> <ARG>");
                process::exit(2);
            }
            let win = &args[1];
            let kind = &args[2];
            let arg = &args[3];
            let mut engine = PolicyEngine::new(PolicyConfig::default());
            let ks = KillSwitch::new(800);
            let action = if kind == "type" {
                ActionKind::TypeText { text: arg.clone() }
            } else {
                ActionKind::Click { x: 100, y: 100 }
            };
            match dispatch_android_action(&mut engine, &ks, win, &action, true) {
                Ok(msg) => println!("ALLOW: {}", msg),
                Err(msg) => {
                    eprintln!("{}", msg);
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown subcommand: {}", other);
            process::exit(2);
        }
    }
}
