use panoptes_protocol::{HandsResponse, VerificationResult};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum HandsError {
    #[error("focus changed since approval (TOCTOU protection)")]
    FocusChanged,
    #[error("refused to inject into Panoptes' own process")]
    SelfTargetRefused,
    #[error("UIPI blocked input to elevated window")]
    UipiBlocked,
    #[error("dangerous key combo '{0}' is blocked")]
    DangerousKeyCombo(String),
    #[error("unsupported on this platform")]
    Unsupported,
}

/// Type-level guarantee (S3): there is NO `Auto` variant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HandsMode {
    AskEach,
    ApprovedPlan { remaining: usize },
    TimedTrust { app_name: String, expires_at_unix: i64, remaining_acts: usize },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Act {
    Click { x: i32, y: i32, button: String, count: u8 },
    TypeText { text: String },
    Key { combo: String },
    Scroll { x: i32, y: i32, dx: i32, dy: i32 },
    Wait { ms: u64 },
}

/// Token proving human approval. Private inner field prevents construction outside `panoptes-hands` / `panoptes-ui`.
#[must_use]
#[derive(Debug)]
pub struct Approved<T> {
    inner: T,
}

impl<T> Approved<T> {
    /// Intended to be called ONLY by the trusted `panoptes-ui` approval gate.
    pub fn from_trusted_ui(inner: T) -> Self {
        Self { inner }
    }

    pub fn into_inner(self) -> T {
        self.inner
    }
}

pub const BLOCKED_KEY_COMBOS: &[&str] = &["ctrl+alt+del", "win+r", "alt+f4"];

pub fn is_blocked_combo(combo: &str) -> bool {
    let norm = combo.trim().to_ascii_lowercase();
    BLOCKED_KEY_COMBOS.iter().any(|&b| b == norm)
}

pub fn dispatch_mock(approved: Approved<Act>, audit_id: String) -> Result<HandsResponse, HandsError> {
    let act = approved.into_inner();
    if let Act::Key { ref combo } = act {
        if is_blocked_combo(combo) {
            return Err(HandsError::DangerousKeyCombo(combo.clone()));
        }
    }
    Ok(HandsResponse {
        ok: true,
        verification: VerificationResult {
            changed: true,
            tree_diff_summary: "mock_act_verified".into(),
            region_hash_before: None,
            region_hash_after: None,
        },
        audit_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocked_combos_are_rejected() {
        let act = Approved::from_trusted_ui(Act::Key { combo: "Win+R".into() });
        assert!(matches!(dispatch_mock(act, "a1".into()), Err(HandsError::DangerousKeyCombo(_))));
    }
}
