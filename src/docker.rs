use crate::models::CommandResult;
use anyhow::{anyhow, Result};
use std::time::Duration;
use tokio::{process::Command, time};

#[derive(Debug, Clone)]
pub struct DockerRunner {
    container: String,
    timeout: Duration,
}

impl DockerRunner {
    pub fn new(container: impl Into<String>, timeout_secs: u64) -> Self {
        Self {
            container: container.into(),
            timeout: Duration::from_secs(timeout_secs),
        }
    }

    pub async fn exec(&self, args: &[String]) -> Result<CommandResult> {
        if args.is_empty() {
            return Err(anyhow!("refusing to execute an empty command"));
        }
        let mut command = Command::new("docker");
        command.arg("exec").arg(&self.container).args(args);
        let output = match time::timeout(self.timeout, command.output()).await {
            Ok(output) => output?,
            Err(_) => {
                return Ok(CommandResult {
                    command: args.to_vec(),
                    status: -1,
                    stdout: String::new(),
                    stderr: "command timed out".into(),
                    timed_out: true,
                })
            }
        };
        Ok(CommandResult {
            command: args.to_vec(),
            status: output.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
            timed_out: false,
        })
    }
}
