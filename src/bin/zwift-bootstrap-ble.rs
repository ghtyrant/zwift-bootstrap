//! This is a separate binary because the packages give it the file capability
//! cap_net_admin+ep. A binary with a file capability runs in secure mode, and glibc then
//! removes LD_PRELOAD, LD_LIBRARY_PATH and TMPDIR from the environment. `launch` must pass
//! these variables on to Wine.

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(name = "zwift-bootstrap-ble", version)]
struct Cli {
    socket: PathBuf,
    /// The bridge ends when this process is no longer its parent.
    #[arg(long)]
    parent: u32,
    /// An inherited TCP listener on 127.0.0.1 for a Wine without AF_UNIX sockets. A client
    /// must send the token in ZWIFT_BLE_TOKEN first.
    #[arg(long)]
    tcp_fd: Option<i32>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let adapter = std::env::var("ZWIFT_BLE_ADAPTER").ok().filter(|name| !name.is_empty());
    let debug = zwift_bootstrap::ble::debug_requested();
    let tcp = match cli.tcp_fd {
        None => None,
        Some(fd) => {
            let token = std::env::var(zwift_bootstrap::BLE_TOKEN_ENV).unwrap_or_default();
            match zwift_bootstrap::ble::TcpFallback::from_fd(fd, token) {
                Ok(tcp) => Some(tcp),
                Err(e) => {
                    eprintln!("ble-bridge: no TCP fallback: {e}");
                    None
                }
            }
        }
    };
    let options = zwift_bootstrap::ble::Options { adapter: adapter.as_deref(), debug, tcp };
    match zwift_bootstrap::ble::serve(&cli.socket, cli.parent, options) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ble-bridge: {e}");
            ExitCode::from(2)
        }
    }
}
