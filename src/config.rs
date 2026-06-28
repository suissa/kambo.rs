use clap::Parser;
use std::path::PathBuf;

#[derive(Debug, Clone, Parser)]
#[command(
    name = "kambo",
    about = "Memory-safe Rust MCP server for authorized security testing"
)]
pub struct Config {
    #[arg(long, env = "KAMBO_CONTAINER_NAME", default_value = "kambo-kali")]
    pub container_name: String,
    #[arg(long, env = "KAMBO_DOCKER_TIMEOUT", default_value_t = 300)]
    pub docker_timeout_secs: u64,
    #[arg(long, env = "KAMBO_OUTPUT_DIR", default_value = "./output")]
    pub output_dir: PathBuf,
    #[arg(long, env = "KAMBO_WORDLISTS_DIR", default_value = "./wordlists")]
    pub wordlists_dir: PathBuf,
    #[arg(long, env = "KAMBO_DB_PATH")]
    pub db_path: Option<PathBuf>,
    #[arg(long, env = "KAMBO_DEFAULT_CONTEXT", default_value = "pentest")]
    pub default_context: String,
}

impl Config {
    pub fn database_path(&self) -> PathBuf {
        self.db_path
            .clone()
            .unwrap_or_else(|| self.output_dir.join("kambo.db"))
    }
}
