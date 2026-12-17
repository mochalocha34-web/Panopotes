#![forbid(unsafe_code)]

use std::path::{Component, Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum JailError {
    #[error("null byte in path")]
    NullByte,
    #[error("absolute or drive-letter path is forbidden")]
    AbsolutePath,
    #[error("parent traversal ('..') is forbidden")]
    ParentTraversal,
    #[error("colon / alternate data stream is forbidden")]
    AlternateDataStream,
    #[error("reserved Windows device name '{0}' is forbidden")]
    ReservedName(String),
    #[error("trailing space or dot is forbidden")]
    TrailingSpaceOrDot,
    #[error("symlink escape is forbidden")]
    Symlink,
    #[error("path escapes workspace root")]
    EscapesRoot,
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

const RESERVED: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8",
    "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
];

pub fn resolve_jailed(root: &Path, rel: &str) -> Result<PathBuf, JailError> {
    if rel.contains('\0') {
        return Err(JailError::NullByte);
    }
    if rel.starts_with('/') || rel.starts_with('\\') {
        return Err(JailError::AbsolutePath);
    }
    if rel.contains(':') {
        return Err(JailError::AlternateDataStream);
    }

    let mut candidate = root.canonicalize()?;
    for seg in rel.split(&['/', '\\'][..]) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(JailError::ParentTraversal);
        }
        if seg.ends_with(' ') || seg.ends_with('.') {
            return Err(JailError::TrailingSpaceOrDot);
        }
        let stem = seg.split('.').next().unwrap_or("").to_ascii_uppercase();
        if RESERVED.contains(&stem.as_str()) {
            return Err(JailError::ReservedName(stem));
        }
        candidate.push(seg);
        if candidate.exists() && std::fs::symlink_metadata(&candidate)?.file_type().is_symlink() {
            return Err(JailError::Symlink);
        }
    }

    let canon_root = root.canonicalize()?;
    for comp in candidate.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(JailError::ParentTraversal);
        }
    }
    if !candidate.starts_with(&canon_root) {
        return Err(JailError::EscapesRoot);
    }
    Ok(candidate)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_traversal_and_ads() {
        let root = std::env::temp_dir();
        assert!(matches!(resolve_jailed(&root, "../etc/passwd"), Err(JailError::ParentTraversal)));
        assert!(matches!(resolve_jailed(&root, "file.txt:stream"), Err(JailError::AlternateDataStream)));
        assert!(matches!(resolve_jailed(&root, "CON"), Err(JailError::ReservedName(_))));
    }
}
