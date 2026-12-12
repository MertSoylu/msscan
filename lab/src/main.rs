//! `cargo run -p msscan-lab` serves both apps on 127.0.0.1 for manual demos.

#[tokio::main]
async fn main() {
    let vuln = msscan_lab::serve_on(msscan_lab::vulnerable::router(), 8001).await;
    let safe = msscan_lab::serve_on(msscan_lab::safe::router(), 8002).await;
    println!("vulnerable lab: {}", vuln.url());
    println!("safe lab:       {}", safe.url());
    println!("These apps are deliberately vulnerable. They listen on 127.0.0.1 only.");
    tokio::signal::ctrl_c().await.ok();
}
