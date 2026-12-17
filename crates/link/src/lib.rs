#![forbid(unsafe_code)]

use thiserror::Error;

pub const CLOUDFLARED_RELEASE_BASE: &str = "https://github.com/cloudflare/cloudflared/releases/download/";

#[derive(Debug, Error)]
pub enum LinkError {
    #[error("untrusted download URL: {0}")]
    UntrustedUrl(String),
    #[error("tunnel failed: {0}")]
    TunnelFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkMode {
    LocalOnly,
    CloudflareQuickTunnel,
    Tailscale { bind_ip: String },
    OutboundRelay { relay_url: String },
}

pub fn validate_cloudflared_url(url: &str) -> Result<(), LinkError> {
    if !url.starts_with(CLOUDFLARED_RELEASE_BASE) {
        return Err(LinkError::UntrustedUrl(url.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_official_cloudflared_url() {
        assert!(validate_cloudflared_url("https://evil.example.com/cloudflared.exe").is_err());
        assert!(validate_cloudflared_url("https://github.com/cloudflare/cloudflared/releases/download/2024.1.0/cloudflared-windows-amd64.exe").is_ok());
    }
}
