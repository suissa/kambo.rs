use crate::{docker::DockerRunner, models::CommandResult, scope::Scope};
use anyhow::Result;

pub async fn recon_subdomains(
    scope: &Scope,
    runner: &DockerRunner,
    domain: &str,
) -> Result<CommandResult> {
    scope.validate(domain)?;
    runner
        .exec(&[
            "subfinder".into(),
            "-silent".into(),
            "-d".into(),
            domain.into(),
        ])
        .await
}

pub async fn scan_ports_fast(
    scope: &Scope,
    runner: &DockerRunner,
    target: &str,
) -> Result<CommandResult> {
    scope.validate(target)?;
    runner
        .exec(&["nmap".into(), "-F".into(), target.into()])
        .await
}

pub async fn scan_vulns(
    scope: &Scope,
    runner: &DockerRunner,
    target: &str,
) -> Result<CommandResult> {
    scope.validate(target)?;
    runner
        .exec(&["nuclei".into(), "-u".into(), target.into(), "-jsonl".into()])
        .await
}
