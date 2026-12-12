use clap::Parser;

/// msscan — evidence-first web application security scanner.
#[derive(Parser, Debug)]
#[command(name = "msscan", version, about)]
struct Cli {
    /// Target URL (only scan systems you are authorized to test).
    target: Option<String>,
}

fn main() {
    let cli = Cli::parse();
    match cli.target {
        Some(t) => println!(
            "msscan {}: scanning engine lands in the next PR ({t})",
            env!("CARGO_PKG_VERSION")
        ),
        None => println!("msscan {}", env!("CARGO_PKG_VERSION")),
    }
}
