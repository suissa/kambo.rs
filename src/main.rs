use anyhow::Result;
use clap::Parser;
use kambo::{config::Config, server};

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();
    server::run_stdio(Config::parse()).await
}
