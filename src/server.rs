use crate::{
    config::Config, database::Database, docker::DockerRunner, models::EngagementContext,
    scope::Scope, tools,
};
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{self, AsyncBufReadExt, AsyncWriteExt, BufReader};

#[derive(Debug, Deserialize)]
#[serde(tag = "tool", rename_all = "snake_case")]
enum Request {
    SetScope {
        targets: Vec<String>,
        exclusions: Option<Vec<String>>,
    },
    ReconSubdomains {
        domain: String,
    },
    ScanPortsFast {
        target: String,
    },
    ScanVulns {
        target: String,
    },
    ContainerStatus,
    Findings,
}

#[derive(Debug, Serialize)]
struct Response<T: Serialize> {
    ok: bool,
    result: Option<T>,
    error: Option<String>,
}

pub async fn run_stdio(config: Config) -> Result<()> {
    let _db = Database::open(&config.database_path())?;
    let runner = DockerRunner::new(&config.container_name, config.docker_timeout_secs);
    let mut scope = Scope::new(Vec::new(), parse_context(&config.default_context));
    let stdin = BufReader::new(io::stdin());
    let mut lines = stdin.lines();
    let mut stdout = io::stdout();
    while let Some(line) = lines.next_line().await? {
        let response = match handle(&mut scope, &runner, &line).await {
            Ok(value) => Response {
                ok: true,
                result: Some(value),
                error: None,
            },
            Err(err) => Response::<serde_json::Value> {
                ok: false,
                result: None,
                error: Some(err.to_string()),
            },
        };
        stdout
            .write_all(serde_json::to_string(&response)?.as_bytes())
            .await?;
        stdout.write_all(b"\n").await?;
    }
    Ok(())
}

async fn handle(scope: &mut Scope, runner: &DockerRunner, line: &str) -> Result<serde_json::Value> {
    match serde_json::from_str::<Request>(line)? {
        Request::SetScope { targets, exclusions } => { scope.targets = targets; scope.exclusions = exclusions.unwrap_or_default(); serde_json::to_value(&scope).map_err(Into::into) }
        Request::ReconSubdomains { domain } => serde_json::to_value(tools::recon_subdomains(scope, runner, &domain).await?).map_err(Into::into),
        Request::ScanPortsFast { target } => serde_json::to_value(tools::scan_ports_fast(scope, runner, &target).await?).map_err(Into::into),
        Request::ScanVulns { target } => serde_json::to_value(tools::scan_vulns(scope, runner, &target).await?).map_err(Into::into),
        Request::ContainerStatus => serde_json::to_value(runner.exec(&["sh".into(), "-lc".into(), "echo healthy".into()]).await?).map_err(Into::into),
        Request::Findings => Err(anyhow!("findings resource is initialized; mutation API is not enabled in this minimal Rust server yet")),
    }
}

fn parse_context(value: &str) -> EngagementContext {
    match value {
        "bug_bounty" => EngagementContext::BugBounty,
        "ctf" => EngagementContext::Ctf,
        _ => EngagementContext::Pentest,
    }
}
