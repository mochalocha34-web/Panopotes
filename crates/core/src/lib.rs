#![forbid(unsafe_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use chrono::Utc;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("pairing code expired or invalid")]
    InvalidPairingCode,
    #[error("replay detected: nonce already used")]
    ReplayDetected,
    #[error("timestamp outside 30s window")]
    TimestampOutOfWindow,
    #[error("target process '{0}' is denied by security policy")]
    ProcessDenied(String),
    #[error("rate limit exceeded ({0} acts/min)")]
    RateLimitExceeded(usize),
    #[error("session revoked or inactive")]
    SessionInactive,
    #[error("audit error: {0}")]
    Audit(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

/// Default denylist of sensitive Windows processes (S6).
pub const DEFAULT_DENIED_PROCESSES: &[&str] = &[
    "consent.exe",
    "credentialuibroker.exe",
    "regedit.exe",
    "1password.exe",
    "bitwarden.exe",
    "keepass.exe",
    "keepassxc.exe",
    "lastpass.exe",
];

#[derive(Debug, Clone)]
pub struct PairingCode {
    pub code: String,
    pub expires_at_unix: i64,
    pub used: bool,
}

impl PairingCode {
    pub fn generate(now_unix: i64) -> Self {
        let mut rng = rand::thread_rng();
        let num: u32 = rng.gen_range(100_000..1_000_000);
        Self {
            code: format!("{num}"),
            expires_at_unix: now_unix + 120,
            used: false,
        }
    }

    pub fn consume(&mut self, candidate: &str, now_unix: i64) -> Result<(), CoreError> {
        if self.used || now_unix > self.expires_at_unix || self.code != candidate {
            return Err(CoreError::InvalidPairingCode);
        }
        self.used = true;
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct NonceCache {
    seen: HashMap<String, i64>,
}

impl NonceCache {
    pub fn check_and_insert(&mut self, nonce: &str, ts_unix: i64, now_unix: i64) -> Result<(), CoreError> {
        if (now_unix - ts_unix).abs() > 30 {
            return Err(CoreError::TimestampOutOfWindow);
        }
        self.seen.retain(|_, &mut t| (now_unix - t).abs() <= 30);
        if self.seen.contains_key(nonce) {
            return Err(CoreError::ReplayDetected);
        }
        self.seen.insert(nonce.to_string(), ts_unix);
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    pub denied_processes: HashSet<String>,
    pub allowlist_only: Option<HashSet<String>>,
    pub max_acts_per_minute: usize,
}

impl Default for PolicyEngine {
    fn default() -> Self {
        Self {
            denied_processes: DEFAULT_DENIED_PROCESSES
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .collect(),
            allowlist_only: None,
            max_acts_per_minute: 30,
        }
    }
}

impl PolicyEngine {
    pub fn check_process(&self, process_name: &str) -> Result<(), CoreError> {
        let norm = process_name.to_ascii_lowercase();
        if self.denied_processes.contains(&norm) {
            return Err(CoreError::ProcessDenied(process_name.to_string()));
        }
        if let Some(allow) = &self.allowlist_only {
            if !allow.contains(&norm) {
                return Err(CoreError::ProcessDenied(process_name.to_string()));
            }
        }
        Ok(())
    }
}

#[derive(Debug, Default)]
pub struct RateLimiter {
    timestamps: VecDeque<i64>,
}

impl RateLimiter {
    pub fn check_and_record(&mut self, now_unix: i64, max_per_min: usize) -> Result<(), CoreError> {
        while let Some(&front) = self.timestamps.front() {
            if now_unix - front >= 60 {
                self.timestamps.pop_front();
            } else {
                break;
            }
        }
        if self.timestamps.len() >= max_per_min {
            return Err(CoreError::RateLimitExceeded(max_per_min));
        }
        self.timestamps.push_back(now_unix);
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEntry {
    pub audit_id: String,
    pub timestamp: String,
    pub phase: String,
    pub tool: String,
    pub decision: String,
    pub target: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

pub struct AuditChain {
    path: PathBuf,
    last_hash: String,
}

impl AuditChain {
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut last_hash = "0".repeat(64);
        if path.exists() {
            let file = File::open(&path)?;
            for line in BufReader::new(file).lines() {
                let line = line?;
                if line.trim().is_empty() {
                    continue;
                }
                let entry: AuditEntry = serde_json::from_str(&line)
                    .map_err(|e| CoreError::Audit(e.to_string()))?;
                last_hash = entry.entry_hash;
            }
        }
        Ok(Self { path, last_hash })
    }

    pub fn append(&mut self, phase: &str, tool: &str, decision: &str, target: &str) -> Result<String, CoreError> {
        let audit_id = Uuid::new_v4().to_string();
        let timestamp = Utc::now().to_rfc3339();
        let canonical = format!(
            "{}|{}|{}|{}|{}|{}|{}",
            audit_id, timestamp, phase, tool, decision, target, self.last_hash
        );
        let entry_hash = hex::encode(Sha256::digest(canonical.as_bytes()));
        let entry = AuditEntry {
            audit_id: audit_id.clone(),
            timestamp,
            phase: phase.to_string(),
            tool: tool.to_string(),
            decision: decision.to_string(),
            target: target.to_string(),
            prev_hash: self.last_hash.clone(),
            entry_hash: entry_hash.clone(),
        };
        let mut file = OpenOptions::new().create(true).append(true).open(&self.path)?;
        writeln!(file, "{}", serde_json::to_string(&entry).map_err(|e| CoreError::Audit(e.to_string()))?)?;
        self.last_hash = entry_hash;
        Ok(audit_id)
    }

    pub fn verify(path: impl AsRef<Path>) -> Result<usize, CoreError> {
        let path = path.as_ref();
        if !path.exists() {
            return Ok(0);
        }
        let file = File::open(path)?;
        let mut expected_prev = "0".repeat(64);
        let mut count = 0;
        for line in BufReader::new(file).lines() {
            let line = line?;
            if line.trim().is_empty() {
                continue;
            }
            let entry: AuditEntry = serde_json::from_str(&line)
                .map_err(|e| CoreError::Audit(e.to_string()))?;
            if entry.prev_hash != expected_prev {
                return Err(CoreError::Audit("prev_hash mismatch".into()));
            }
            let canonical = format!(
                "{}|{}|{}|{}|{}|{}|{}",
                entry.audit_id, entry.timestamp, entry.phase, entry.tool, entry.decision, entry.target, entry.prev_hash
            );
            let computed = hex::encode(Sha256::digest(canonical.as_bytes()));
            if computed != entry.entry_hash {
                return Err(CoreError::Audit("entry_hash mismatch".into()));
            }
            expected_prev = entry.entry_hash;
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairing_code_single_use_and_expiry() {
        let mut pc = PairingCode::generate(1000);
        let code = pc.code.clone();
        assert!(pc.consume(&code, 1200).is_err()); // expired
        let mut pc2 = PairingCode::generate(1000);
        let code2 = pc2.code.clone();
        assert!(pc2.consume(&code2, 1050).is_ok());
        assert!(pc2.consume(&code2, 1051).is_err()); // single use
    }

    #[test]
    fn nonce_replay_and_window() {
        let mut cache = NonceCache::default();
        assert!(cache.check_and_insert("n1", 1000, 1010).is_ok());
        assert!(cache.check_and_insert("n1", 1000, 1011).is_err());
        assert!(cache.check_and_insert("n2", 900, 1011).is_err());
    }

    #[test]
    fn policy_denies_password_managers() {
        let policy = PolicyEngine::default();
        assert!(policy.check_process("1password.exe").is_err());
        assert!(policy.check_process("notepad.exe").is_ok());
    }
}
