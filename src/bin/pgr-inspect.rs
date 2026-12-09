use passgo_rules::release;
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() != 3 {
        return Err("usage: pgr-inspect PACKAGE OUTPUT_JSON".into());
    }
    let info = release::inspect_file(Path::new(&args[1]))?;
    let output = serde_json::to_vec_pretty(&info)?;
    if output.len() > 8 * 1024 * 1024 {
        return Err("release inspection exceeds metadata limit".into());
    }
    std::fs::write(&args[2], output)?;
    Ok(())
}
