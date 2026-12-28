//! What a request body may point at.
//!
//! A write that names an object its author may not read is refused exactly as one naming an object
//! that does not exist. Anything else is an answer to "does this id exist", which target hiding is
//! there to withhold `[Def §Targeted Objects]`.

use crate::core::{Access, Role};
use crate::model::{ObjectId, Targeting};

use super::super::{ApiError, AppState, store::StorageError};

/// Refuse unless `role` may read the event.
pub(crate) async fn event(state: &AppState, role: Role, id: &ObjectId) -> Result<(), ApiError> {
    let found = state.storage.get_event(id).await;
    let targeting = found.as_ref().map(|event| event.content.targeting());
    readable(role, "eventID", id, targeting)
}

/// Refuse unless `role` may read the programme.
pub(crate) async fn program(state: &AppState, role: Role, id: &ObjectId) -> Result<(), ApiError> {
    let found = state.storage.get_program(id).await;
    let targeting = found.as_ref().map(|program| program.content.targeting());
    readable(role, "programID", id, targeting)
}

fn readable(
    role: Role,
    field: &'static str,
    id: &ObjectId,
    found: Result<Targeting<'_>, &StorageError>,
) -> Result<(), ApiError> {
    match found {
        Ok(targeting) if Access::by_id(role).visible(targeting).is_some() => Ok(()),
        Ok(_) | Err(StorageError::NotFound { .. }) => {
            Err(ApiError::Storage(StorageError::DanglingReference {
                field,
                value: id.to_string(),
            }))
        }
        Err(e) => Err(ApiError::Storage(e.clone())),
    }
}
