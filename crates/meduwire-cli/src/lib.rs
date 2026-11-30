pub mod client;
pub mod updater;

pub use client::{ClientEvent, MessengerClient};
pub use updater::{check_for_updates, ReleaseManifest, UpdateCheckResult, DEFAULT_MANIFEST_URL};
