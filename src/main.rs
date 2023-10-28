mod asym;
mod cli;
mod crypto;
mod embedded;
mod storage;
mod vault;

use clap::Parser;

fn main() {
    let args = cli::Cli::parse();
    if let Err(e) = cli::run(args) {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
