use clap::Parser;

#[tokio::main]
async fn main() {
    let cli = msscan::cli::Cli::parse();
    let code = msscan::cli::run(cli).await;
    std::process::exit(code);
}
