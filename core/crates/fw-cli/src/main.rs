use std::process::ExitCode;

use clap::Parser;
use fw_cli::output::print_error;
use fw_cli::{run_cli, Cli};

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    match run_cli(cli).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            print_error(json_mode, &err);
            ExitCode::from(err.exit_code())
        }
    }
}
