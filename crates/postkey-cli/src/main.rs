use clap::Parser;
use postkey_cli::{run_cli, Cli};
use std::io;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut stdout = io::stdout().lock();
    let mut stderr = io::stderr().lock();
    let code = run_cli(cli, &mut stdout, &mut stderr).await;
    ExitCode::from(code.code() as u8)
}
