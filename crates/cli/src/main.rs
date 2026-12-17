#![forbid(unsafe_code)]

use std::env;
use std::path::PathBuf;
use panoptes_core::{AuditChain, PairingCode};

fn main() {
    let args: Vec<String> = env::args().collect();
    let cmd = args.get(1).map(String::as_str).unwrap_or("help");

    match cmd {
        "pair" => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let pc = PairingCode::generate(now);
            println!("Panoptes Pairing Code (valid 120s, single-use): {}", pc.code);
        }
        "audit" if args.get(2).map(String::as_str) == Some("verify") => {
            let path = args.get(3).map(PathBuf::from).unwrap_or_else(|| PathBuf::from(".panoptes_audit.jsonl"));
            match AuditChain::verify(&path) {
                Ok(n) => println!("Audit chain OK: {n} entries verified."),
                Err(e) => {
                    eprintln!("Audit chain FAILED: {e}");
                    std::process::exit(1);
                }
            }
        }
        "doctor" => {
            println!("Panoptes Doctor:");
            println!("  OS: {}", std::env::consts::OS);
            println!("  Arch: {}", std::env::consts::ARCH);
            println!("  Bridge tools: {}", panoptes_bridge::list_mcp_tools().len());
        }
        _ => {
            println!("Panoptes CLI");
            println!("Usage: panoptes <pair | audit verify [path] | doctor>");
        }
    }
}
