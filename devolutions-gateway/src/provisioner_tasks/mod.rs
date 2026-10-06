//! Work the provisioner asks Gateway to do: each request is a Task recorded in `gateway.db`, run as a job on the job
//! queue.
//!
//! A Task may keep files between its attempts in a workspace, `<RecordingPath>/.tasks/<task id>/`. It lives under the
//! recording folder so it gets the same access rules as the recordings, and it goes away when the Task ends.

pub mod ai;
pub mod ai_key_store;
pub mod recording_ai_analysis;

use camino::{Utf8Path, Utf8PathBuf};
use provisioner_task::ProvisionerTaskStore;
use time::OffsetDateTime;
use uuid::Uuid;

/// Folder of the Task workspaces, in the recording folder.
pub const WORKSPACES_DIR: &str = ".tasks";

/// Why one attempt of a Task failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttemptError {
    /// Worth another attempt later, such as a rate limit or a network error.
    Transient(String),
    /// Another attempt would fail the same way.
    Permanent(String),
    /// The attempt was cancelled before its end, such as when it ran out of time.
    Cancelled,
}

pub(crate) fn workspace(recording_path: &Utf8Path, task_id: Uuid) -> Utf8PathBuf {
    recording_path.join(WORKSPACES_DIR).join(task_id.to_string())
}

/// Deletes the workspaces of Tasks that ended, or that `gateway.db` doesn't know.
///
/// A workspace normally goes away with its Task, but a crash or a lost job can leave one behind, so call this at startup.
pub async fn remove_stale_workspaces(
    tasks: &dyn ProvisionerTaskStore,
    recording_path: &Utf8Path,
    now: OffsetDateTime,
) -> anyhow::Result<()> {
    let workspaces = recording_path.join(WORKSPACES_DIR);

    let mut entries = match tokio::fs::read_dir(&workspaces).await {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };

    while let Some(entry) = entries.next_entry().await? {
        let task_id = entry.file_name().to_str().and_then(|name| Uuid::parse_str(name).ok());

        let unfinished = match task_id {
            Some(task_id) => tasks
                .get(task_id, now)
                .await?
                .is_some_and(|task| !task.state.is_finished()),
            None => false,
        };

        if !unfinished {
            let path = entry.path();
            info!(path = %path.display(), "Remove a stale task workspace");
            remove_all(&path).await;
        }
    }

    Ok(())
}

pub(crate) async fn remove_workspace(recording_path: &Utf8Path, task_id: Uuid) {
    remove_all(workspace(recording_path, task_id).as_std_path()).await;
}

async fn remove_all(path: &std::path::Path) {
    let removed = if path.is_dir() {
        tokio::fs::remove_dir_all(path).await
    } else {
        tokio::fs::remove_file(path).await
    };

    match removed {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => warn!(path = %path.display(), %error, "Failed to remove a task workspace"),
    }
}
