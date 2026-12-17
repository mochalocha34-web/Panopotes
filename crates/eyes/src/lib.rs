use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EyesError {
    #[error("capture failed: {0}")]
    CaptureFailed(String),
    #[error("uia failed: {0}")]
    UiaFailed(String),
    #[error("unsupported on this platform")]
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WindowInfo {
    pub hwnd: u64,
    pub title: String,
    pub process: String,
    pub pid: u32,
    pub rect: Rect,
    pub focused: bool,
    pub minimized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiNode {
    pub id: String,
    pub role: String,
    pub name: String,
    pub automation_id: String,
    pub rect: Rect,
    pub enabled: bool,
    pub offscreen: bool,
    pub is_password: bool,
    pub patterns: Vec<String>,
}

/// Map a downscaled image coordinate `(img_x, img_y)` back to virtual desktop pixels.
pub fn image_to_virtual_coords(
    img_x: i32,
    img_y: i32,
    scale: f64,
    monitor_origin_x: i32,
    monitor_origin_y: i32,
) -> (i32, i32) {
    let vx = monitor_origin_x + ((img_x as f64) / scale).round() as i32;
    let vy = monitor_origin_y + ((img_y as f64) / scale).round() as i32;
    (vx, vy)
}

pub trait EyesBackend: Send + Sync {
    fn window_list(&self) -> Result<Vec<WindowInfo>, EyesError>;
    fn ui_tree(&self, hwnd: Option<u64>, depth: usize, max_nodes: usize) -> Result<Vec<UiNode>, EyesError>;
}

pub struct MockEyes;

impl EyesBackend for MockEyes {
    fn window_list(&self) -> Result<Vec<WindowInfo>, EyesError> {
        Ok(vec![WindowInfo {
            hwnd: 1001,
            title: "Untitled - Notepad".into(),
            process: "notepad.exe".into(),
            pid: 4242,
            rect: Rect { left: 0, top: 0, right: 800, bottom: 600 },
            focused: true,
            minimized: false,
        }])
    }

    fn ui_tree(&self, _hwnd: Option<u64>, _depth: usize, _max_nodes: usize) -> Result<Vec<UiNode>, EyesError> {
        Ok(vec![UiNode {
            id: "n0".into(),
            role: "Edit".into(),
            name: "Text Editor".into(),
            automation_id: "15".into(),
            rect: Rect { left: 10, top: 40, right: 790, bottom: 590 },
            enabled: true,
            offscreen: false,
            is_password: false,
            patterns: vec!["Value".into()],
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coordinate_mapping_handles_negative_origin_and_scale() {
        let (vx, vy) = image_to_virtual_coords(500, 250, 0.5, -1920, 0);
        assert_eq!((vx, vy), (-920, 500));
    }
}
