//! What a VEN keeps across a restart, and where.

use std::collections::BTreeSet;
use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::reporting::ReportKey;
use crate::model::{Event, ObjectId, Program, Timestamp};

/// The state's format. A file written in another is refused.
const FORMAT: u32 = 2;

/// Everything a VEN needs to go on without the VTN: the schedule it holds, and which reports it has
/// filed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VenState {
    #[serde(deserialize_with = "this_format")]
    format: u32,
    /// The VEN object's id, once registered.
    pub ven_id: Option<ObjectId>,
    /// The events held, including ended ones that may still owe a report.
    pub events: Vec<HeldEvent>,
    /// The programmes those events belong to.
    pub programs: Vec<Program>,
    /// The reports already filed.
    pub reported: BTreeSet<ReportKey>,
}

impl Default for VenState {
    fn default() -> Self {
        Self {
            format: FORMAT,
            ven_id: None,
            events: Vec::new(),
            programs: Vec::new(),
            reported: BTreeSet::new(),
        }
    }
}

fn this_format<'de, D: serde::Deserializer<'de>>(input: D) -> Result<u32, D::Error> {
    match u32::deserialize(input)? {
        FORMAT => Ok(FORMAT),
        other => Err(serde::de::Error::custom(format!(
            "this state was written in format {other}, and this version reads format {FORMAT}"
        ))),
    }
}

/// One event, as last read.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HeldEvent {
    /// The event.
    pub event: Event,
    /// When this version was first read, which is what a start of "now" means.
    pub read_at: Timestamp,
}

/// Where a VEN's state is kept. [`StateFile`] is a file; implement this for flash or a database.
///
/// [`VenRuntime::with_state`](super::VenRuntime::with_state) loads once, and the runtime saves after
/// every change. Saving is called from async code and should be quick.
pub trait StateStore: std::fmt::Debug + Send + Sync + 'static {
    /// The saved state, or `None` if nothing was ever saved.
    ///
    /// # Errors
    ///
    /// When there is something that cannot be read. Do not report that as `None`: the VEN would
    /// forget what it owes.
    fn load(&self) -> io::Result<Option<VenState>>;

    /// Replace the saved state. A failure part-way must leave the previous one readable.
    fn save(&self, state: &VenState) -> io::Result<()>;
}

/// State in a JSON file, replaced atomically.
#[derive(Debug, Clone)]
pub struct StateFile(PathBuf);

impl StateFile {
    /// Keep the state at this path. The directory must exist.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self(path.into())
    }

    /// Where the state is kept.
    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl StateStore for StateFile {
    fn load(&self) -> io::Result<Option<VenState>> {
        let bytes = match std::fs::read(&self.0) {
            Ok(bytes) => bytes,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        serde_json::from_slice(&bytes).map(Some).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}; move it away to start afresh", self.0.display()),
            )
        })
    }

    fn save(&self, state: &VenState) -> io::Result<()> {
        use std::io::Write as _;
        let bytes = serde_json::to_vec(state)?;
        let mut unfinished = self.0.clone().into_os_string();
        unfinished.push(".new");
        let mut file = std::fs::File::create(&unfinished)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        std::fs::rename(&unfinished, &self.0)?;
        // The rename itself is lost in a power cut until its directory is written.
        #[cfg(unix)]
        {
            let directory = self.0.parent().filter(|p| !p.as_os_str().is_empty());
            std::fs::File::open(directory.unwrap_or(Path::new(".")))?.sync_all()?;
        }
        Ok(())
    }
}
