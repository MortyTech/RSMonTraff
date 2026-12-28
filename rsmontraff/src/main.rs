//! Per-IP traffic usage exporter for Prometheus, built on eBPF.

mod addr;
mod config;
mod deltas;
mod exporter;
mod kernel;
mod server;

use std::{env, process::ExitCode};

use anyhow::{Context as _, Result};
use tokio::{
    net::TcpListener,
    signal::unix::{SignalKind, signal},
};

use crate::{config::Config, exporter::Exporter, kernel::Kernel};

fn main() -> ExitCode {
    if let Some(arg) = env::args().nth(1) {
        match arg.as_str() {
            "-h" | "-help" | "--help" => print!("{}", config::HELP),
            "-v" | "-version" | "--version" => {
                println!("rsmontraff version {}", env!("CARGO_PKG_VERSION"));
            }
            _ => {
                eprint!("Unknown argument: {arg}\n\n{}", config::HELP);
                return ExitCode::from(2);
            }
        }
        return ExitCode::SUCCESS;
    }

    let result = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("start the async runtime")
        .and_then(|runtime| runtime.block_on(run()));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("Fatal: {err:#}");
            ExitCode::FAILURE
        }
    }
}

async fn run() -> Result<()> {
    // Validate all configuration before touching the kernel.
    let config = Config::from_env()?;
    let listener = TcpListener::bind((config.bind_addr.as_str(), config.port))
        .await
        .with_context(|| {
            format!(
                "unable to bind to {} port {}",
                config.bind_addr, config.port
            )
        })?;

    let mut kernel = Kernel::load(&config)?;
    let (traffic, dropped) = (kernel.traffic()?, kernel.dropped()?);

    // Trap signals before attaching, so the filters are always cleaned up.
    let mut interrupt = signal(SignalKind::interrupt())?;
    let mut terminate = signal(SignalKind::terminate())?;

    kernel.attach(&config.interface)?;
    let exporter = Exporter::new(traffic, dropped, &config.interface);
    eprintln!(
        "Serving http://{}/metrics for interface {}",
        listener.local_addr()?,
        config.interface
    );

    tokio::select! {
        never = server::serve(listener, exporter) => match never {},
        _ = interrupt.recv() => {}
        _ = terminate.recv() => {}
    }
    eprintln!(
        "Signal caught, removing TC filters from {}...",
        config.interface
    );
    kernel.detach();
    Ok(())
}
