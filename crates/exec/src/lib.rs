#![forbid(unsafe_code)]

use std::collections::HashSet;
use std::path::PathBuf;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExecError {
    #[error("program '{0}' is not in the exec allowlist")]
    NotAllowlisted(String),
    #[error("execution failed: {0}")]
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct ExecPolicy {
    pub allowed_programs: HashSet<String>,
    pub max_output_bytes: usize,
    pub timeout_secs: u64,
}

impl Default for ExecPolicy {
    fn default() -> Self {
        Self {
            allowed_programs: HashSet::new(),
            max_output_bytes: 64 * 1024,
            timeout_secs: 30,
        }
    }
}

#[derive(Debug, Clone)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub cwd: PathBuf,
}

pub fn validate_command(policy: &ExecPolicy, spec: &CommandSpec) -> Result<(), ExecError> {
    let prog = spec.program.to_ascii_lowercase();
    if !policy.allowed_programs.contains(&prog) {
        return Err(ExecError::NotAllowlisted(spec.program.clone()));
    }
    Ok(())
}
