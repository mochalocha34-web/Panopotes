#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BridgeError {
    #[error("forbidden Host or Origin header (DNS-rebinding defense)")]
    ForbiddenOrigin,
    #[error("invalid JSON-RPC payload")]
    InvalidPayload,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: &'static str,
    pub tier: &'static str,
    pub description: &'static str,
}

pub fn list_mcp_tools() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "screen_look",
            tier: "eyes",
            description: "Capture monitor screenshot (downscaled)",
        },
        McpToolSpec {
            name: "screen_zoom",
            tier: "eyes",
            description: "Full-resolution PNG crop",
        },
        McpToolSpec {
            name: "ui_tree",
            tier: "eyes",
            description: "Read UI Automation tree (passwords redacted)",
        },
        McpToolSpec {
            name: "window_list",
            tier: "eyes",
            description: "List visible top-level windows",
        },
        McpToolSpec {
            name: "window_focus",
            tier: "hands",
            description: "Focus a window by hwnd",
        },
        McpToolSpec {
            name: "click",
            tier: "hands",
            description: "Click at virtual-screen coordinates",
        },
        McpToolSpec {
            name: "type_text",
            tier: "hands",
            description: "Type Unicode text",
        },
        McpToolSpec {
            name: "key",
            tier: "hands",
            description: "Press a key combo",
        },
        McpToolSpec {
            name: "scroll",
            tier: "hands",
            description: "Scroll at coordinates",
        },
        McpToolSpec {
            name: "fs_list",
            tier: "files_read",
            description: "List jailed workspace files",
        },
        McpToolSpec {
            name: "fs_read",
            tier: "files_read",
            description: "Read jailed workspace file",
        },
        McpToolSpec {
            name: "fs_write",
            tier: "files_write",
            description: "Write jailed workspace file (approved)",
        },
        McpToolSpec {
            name: "run_command",
            tier: "exec",
            description: "Run allowlisted command in Job Object",
        },
    ]
}

pub fn validate_local_host_header(host: &str) -> Result<(), BridgeError> {
    let h = host.trim().to_ascii_lowercase();
    if h.starts_with("127.0.0.1") || h.starts_with("localhost") || h.starts_with("[::1]") {
        Ok(())
    } else {
        Err(BridgeError::ForbiddenOrigin)
    }
}
