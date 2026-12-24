//! What must hold for any bytes a peer sends. Shared by the fuzz targets and `cargo xtask
//! check-messages`, which includes this file and runs it on stable.

use std::fmt::Debug;

use serde::{Serialize, de::DeserializeOwned};

mod messages;
pub use messages::MESSAGES;

/// [`check`] for one type.
pub type Check = fn(&[u8]) -> bool;

/// Reads one message as `T`. Returns whether it was accepted.
///
/// # Panics
///
/// When an accepted message cannot be written, or reads back as something else.
pub fn check<T: DeserializeOwned + Serialize + PartialEq + Debug>(bytes: &[u8]) -> bool {
    let Ok(read) = serde_json::from_slice::<T>(bytes) else {
        return false;
    };
    let written = serde_json::to_vec(&read).expect("a message that was read can be written");
    let back: T = serde_json::from_slice(&written).expect("a message we wrote can be read");
    assert_eq!(read, back, "a message changed on its way through the model");
    true
}
