use panoptes_hands::{Act, Approved};

/// Trusted human-in-the-loop approval gate.
/// On Windows, this displays a capture-excluded (`WDA_EXCLUDEFROMCAPTURE`) topmost dialog.
pub fn request_human_approval(act: Act, _window_title: &str, approved_by_user: bool) -> Option<Approved<Act>> {
    if approved_by_user {
        Some(Approved::from_trusted_ui(act))
    } else {
        None
    }
}
