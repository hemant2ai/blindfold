use std::env;
use std::fs;
use std::io::{self, BufRead, Write};
use std::process;
use std::time::Instant;

use blindfold::mcp::McpServer;
use blindfold::platform::get_windows_foreground_title;
use blindfold::policy::{ActionKind, PolicyConfig, PolicyDecision, PolicyEngine};
use blindfold::redact::{RedactRegion, RgbaFrame};

fn print_help() {
    println!(
        "blindfold {} — policy and frame-redaction utilities\n\n\
         USAGE:\n  \
         blindfold check <WINDOW_LABEL> <click|type> <ARG>\n  \
         blindfold active-window\n  \
         blindfold redact-bmp <IN.bmp> <OUT.bmp> <X> <Y> <W> <H>\n  \
         blindfold redact-demo\n  \
         blindfold mcp",
        env!("CARGO_PKG_VERSION")
    );
}

fn run_mcp_stdio() -> io::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    let mut server = McpServer::new();
    let mut line = String::new();
    let mut input = stdin.lock();

    loop {
        line.clear();
        if input.read_line(&mut line)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = server.handle_line(&line) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        print_help();
        return;
    }
    match args[0].as_str() {
        "mcp" => {
            if let Err(error) = run_mcp_stdio() {
                eprintln!("MCP stdio error: {error}");
                process::exit(1);
            }
        }
        "active-window" => match get_windows_foreground_title() {
            Ok(title) => {
                let mut engine = PolicyEngine::new(PolicyConfig::default());
                let decision =
                    engine.evaluate(&title, &ActionKind::Click { x: 0, y: 0 }, Instant::now());
                println!("window={:?} decision={:?}", title, decision);
            }
            Err(error) => {
                eprintln!("Error querying active window: {error}");
                process::exit(1);
            }
        },
        "redact-bmp" => {
            if args.len() < 7 {
                eprintln!("Usage: blindfold redact-bmp <IN.bmp> <OUT.bmp> <X> <Y> <W> <H>");
                process::exit(2);
            }
            let data = fs::read(&args[1]).unwrap_or_else(|error| {
                eprintln!("Failed to read '{}': {error}", args[1]);
                process::exit(1);
            });
            let mut frame = RgbaFrame::from_bmp_bytes(&data).unwrap_or_else(|error| {
                eprintln!("BMP decode error: {error}");
                process::exit(1);
            });
            let parse = |value: &str, name: &str| {
                value.parse::<u32>().unwrap_or_else(|error| {
                    eprintln!("{name} must be a non-negative integer: {error}");
                    process::exit(2);
                })
            };
            let x = parse(&args[3], "X");
            let y = parse(&args[4], "Y");
            let width = parse(&args[5], "W");
            let height = parse(&args[6], "H");
            if let Err(error) = frame.redact_region(RedactRegion {
                x,
                y,
                width,
                height,
            }) {
                eprintln!("BMP redaction error: {error}");
                process::exit(1);
            }
            let encoded = frame.to_bmp_bytes().unwrap_or_else(|error| {
                eprintln!("BMP encode error: {error}");
                process::exit(1);
            });
            fs::write(&args[2], encoded).unwrap_or_else(|error| {
                eprintln!("Failed to write '{}': {error}", args[2]);
                process::exit(1);
            });
            println!(
                "Redacted region ({x}, {y}, {width}x{height}) -> {}",
                args[2]
            );
        }
        "redact-demo" => {
            let mut frame = RgbaFrame::new(64, 64, [255, 255, 255, 255]).unwrap_or_else(|error| {
                eprintln!("Failed to create demo frame: {error}");
                process::exit(1);
            });
            frame
                .redact_region(RedactRegion {
                    x: 10,
                    y: 10,
                    width: 20,
                    height: 10,
                })
                .expect("valid demo redaction region");
            println!(
                "Redacted 64x64 frame: center_pixel={:?}, corner_pixel={:?}",
                frame.pixel_at(15, 15),
                frame.pixel_at(0, 0)
            );
        }
        "check" => {
            if args.len() < 4 {
                eprintln!("Usage: blindfold check <WINDOW_LABEL> <click|type> <ARG>");
                process::exit(2);
            }
            let action = match args[2].as_str() {
                "type" => ActionKind::TypeText {
                    text: args[3].clone(),
                },
                "click" => ActionKind::Click { x: 100, y: 100 },
                other => {
                    eprintln!("Unsupported action kind: {other}");
                    process::exit(2);
                }
            };
            let mut engine = PolicyEngine::new(PolicyConfig::default());
            match engine.evaluate(&args[1], &action, Instant::now()) {
                PolicyDecision::Allow => println!("ALLOW: policy accepted the supplied label"),
                PolicyDecision::Deny(reason) => {
                    eprintln!("BLOCKED: {reason}");
                    process::exit(1);
                }
            }
        }
        other => {
            eprintln!("Unknown subcommand: {other}");
            process::exit(2);
        }
    }
}
