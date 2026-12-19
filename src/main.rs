use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use dll_proxy_generator::arch::{ImportSymbol, Target};
use dll_proxy_generator::{generate_proxy, ArchOverride, GenerateRequest};

/// Generate a codeless forwarding proxy DLL for an arbitrary DLL.
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// Extra DLL to import (triggers sideloading when the proxy is loaded)
    #[arg(short = 'd', long)]
    import_dll: Option<String>,

    /// Import name or ordinal (e.g. DummyExport or #1)
    #[arg(short = 'i', long)]
    import: Option<ImportSymbol>,

    /// Target DLL path/name to forward exports to; defaults to System32\<input filename>
    #[arg(short, long)]
    proxy_target: Option<String>,

    /// Output file path; defaults to the input DLL's file name in the current directory
    #[arg(short, long)]
    output: Option<PathBuf>,

    /// Target architecture or hybrid mode: x64, x86, arm64, arm64ec, arm64x, x64x, arm,
    /// or a numeric COFF machine ID (decimal or 0x hex)
    #[arg(short, long, default_value = "x64")]
    machine: Target,

    /// Override reference DLL for the x64/ARM64EC view
    #[arg(long)]
    x64_dll: Option<PathBuf>,

    /// Override export forward target for the x64/ARM64EC view
    #[arg(long)]
    x64_proxy_target: Option<String>,

    /// Override extra import DLL for the x64/ARM64EC view
    #[arg(long)]
    x64_import_dll: Option<String>,

    /// Override extra import name or ordinal for the x64/ARM64EC view
    #[arg(long)]
    x64_import: Option<ImportSymbol>,

    /// Override reference DLL for the native ARM64 view
    #[arg(long)]
    arm64_dll: Option<PathBuf>,

    /// Override export forward target for the native ARM64 view
    #[arg(long)]
    arm64_proxy_target: Option<String>,

    /// Override extra import DLL for the native ARM64 view
    #[arg(long)]
    arm64_import_dll: Option<String>,

    /// Override extra import name or ordinal for the native ARM64 view
    #[arg(long)]
    arm64_import: Option<ImportSymbol>,

    /// Path to reference DLL whose exports will be forwarded
    dll: PathBuf,
}

fn main() -> ExitCode {
    let args = Args::parse();
    if let Err(err) = run(args) {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

fn run(args: Args) -> Result<(), Box<dyn std::error::Error>> {
    let output = match args.output {
        Some(p) => p,
        None => {
            let name = args
                .dll
                .file_name()
                .ok_or_else(|| format!("input path '{}' has no file name", args.dll.display()))?;
            PathBuf::from(name)
        }
    };

    let req = GenerateRequest {
        target: args.machine,
        dll: args.dll,
        proxy_target: args.proxy_target,
        import_dll: args.import_dll,
        import: args.import,
        x64_override: ArchOverride {
            dll: args.x64_dll,
            proxy_target: args.x64_proxy_target,
            import_dll: args.x64_import_dll,
            import: args.x64_import,
        },
        arm64_override: ArchOverride {
            dll: args.arm64_dll,
            proxy_target: args.arm64_proxy_target,
            import_dll: args.arm64_import_dll,
            import: args.arm64_import,
        },
    };

    let bytes = generate_proxy(&req)?;
    fs::write(&output, bytes)?;
    Ok(())
}
