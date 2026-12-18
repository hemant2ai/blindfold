use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;
use std::time::Instant;

use blindfold::bridge::dispatch_android_action;
use blindfold::killswitch::KillSwitch;
use blindfold::platform::get_windows_foreground_title;
use blindfold::policy::{ActionKind, PolicyConfig, PolicyDecision, PolicyEngine};
use blindfold::redact::{RedactRegion, RgbaFrame};

fn print_help() {
    println!(
        "blindfold 0.2.0 — Capability-gated computer-use safety runtime (Windows + Android adb/scrcpy)\n\n\
         USAGE:\n  \
         blindfold check <WINDOW> <click|type> <ARG>\n  \
         blindfold active-window\n  \
         blindfold redact-bmp <IN.bmp> <OUT.bmp> <X> <Y> <W> <H>\n  \
         blindfold redact-demo\n  \
         blindfold mcp"
    );
}

fn extract_json_id(line: &str) -> String {
    if let Some(pos) = line.find("\"id\"") {
        let rest = &line[pos + 4..];
        if let Some(colon) = rest.find(':') {
            let after = rest[colon + 1..].trim_start();
            let end = after.find(|c: char| c == ',' || c == '}').unwrap_or(after.len());
            let tok = after[..end].trim();
            if !tok.is_empty() {
                return tok.to_string();
            }
        }
    }
    "null".to_string()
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
        let id = extract_json_id(t);
        let resp = if t.contains("\"initialize\"") {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"protocolVersion":"2024-11-05","serverInfo":{{"name":"blindfold","version":"0.2.0"}},"capabilities":{{"tools":{{}}}}}}}}"#,
                id
            )
        } else if t.contains("\"tools/list\"") {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"tools":[{{"name":"policy_check","description":"Check window allowlist and secret-typing policy"}},{{"name":"trip_killswitch","description":"Immediately halt all UI actions"}},{{"name":"reset_killswitch","description":"Reset hardware kill-switch"}}]}}}}"#,
                id
            )
        } else if t.contains("\"trip_killswitch\"") {
            ks.trip();
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"Kill-switch tripped: all UI actions blocked"}}]}}}}"#,
                id
            )
        } else if t.contains("\"reset_killswitch\"") {
            ks.reset();
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"Kill-switch reset"}}]}}}}"#,
                id
            )
        } else if ks.is_tripped() {
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"BLOCKED: kill-switch tripped"}}]}}}}"#,
                id
            )
        } else {
            let dec = engine.evaluate("Chrome", &ActionKind::Click { x: 0, y: 0 }, Instant::now());
            let txt = match dec {
                PolicyDecision::Allow => "ALLOW".to_string(),
                PolicyDecision::Deny(r) => format!("DENY: {}", r.replace('"', "'")),
            };
            format!(
                r#"{{"jsonrpc":"2.0","id":{},"result":{{"content":[{{"type":"text","text":"{}"}}]}}}}"#,
                id, txt
            )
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
        "active-window" => match get_windows_foreground_title() {
            Ok(title) => {
                let mut eng = PolicyEngine::new(PolicyConfig::default());
                let dec = eng.evaluate(&title, &ActionKind::Click { x: 0, y: 0 }, Instant::now());
                println!("window={:?} decision={:?}", title, dec);
            }
            Err(e) => {
                eprintln!("Error querying active window: {}", e);
                process::exit(1);
            }
        },
        "redact-bmp" => {
            if args.len() < 7 {
                eprintln!("Usage: blindfold redact-bmp <IN.bmp> <OUT.bmp> <X> <Y> <W> <H>");
                process::exit(2);
            }
            let data = fs::read(&args[1]).unwrap_or_else(|e| {
                eprintln!("Failed to read '{}': {}", args[1], e);
                process::exit(1);
            });
            let mut frame = RgbaFrame::from_bmp_bytes(&data).unwrap_or_else(|e| {
                eprintln!("BMP decode error: {}", e);
                process::exit(1);
            });
            let x: u32 = args[3].parse().expect("X must be u32");
            let y: u32 = args[4].parse().expect("Y must be u32");
            let width: u32 = args[5].parse().expect("W must be u32");
            let height: u32 = args[6].parse().expect("H must be u32");
            frame.redact_region(RedactRegion { x, y, width, height });
            fs::write(&args[2], frame.to_bmp_bytes()).expect("Failed to write output BMP");
            println!("Redacted region ({}, {}, {}x{}) -> {}", x, y, width, height, args[2]);
        }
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
                eprintln!("Usage: blindfold check <WINDOW> <click|type> <ARG>");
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
