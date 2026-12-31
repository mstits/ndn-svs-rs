use std::io::{self, Read};
use svs_v3_lab::{MAX_BYTES, Vector};

fn run() -> Result<(), &'static str> {
    let now = std::env::args()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("expected Unix seconds")?;
    let mut text = String::new();
    let limit = 4 * MAX_BYTES + 4;
    io::stdin()
        .take((limit + 1) as u64)
        .read_to_string(&mut text)
        .map_err(|_| "expected hex text")?;
    if text.len() > limit {
        return Err("oversized input");
    }
    let mut lines = text.lines();
    let mut read = || {
        let raw = hex::decode(lines.next().ok_or("expected two hex vectors")?)
            .map_err(|_| "invalid hex")?;
        Vector::decode(&raw, now)
    };
    let local = read()?;
    let peer = read()?;
    if lines.next().is_some() {
        return Err("extra input");
    }
    println!("{}", local.plan_json(&peer)?);
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(e) = run() {
        eprintln!("svs-v3-lab: {e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
