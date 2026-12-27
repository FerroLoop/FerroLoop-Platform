//! Durable operator drafts. Only the live call that recorded a draft may submit it.
//! Recovery lists and dismisses evidence without consulting current routes.

use std::fs::{self, File, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use fl_wire::identity::RouteEntry;
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    HttpRequest, HttpResponse, HubAuthority, HubState, QueuedOperatorPrompt, SavedPromptAttachment,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Registration {
    pub(crate) id: String,
    #[serde(flatten)]
    route: RouteEvidence,
    #[serde(skip)]
    observed_route: Option<String>,
}

impl Registration {
    pub(crate) fn capture(
        session_id: &str,
        persona: Option<&str>,
        entry: Option<&RouteEntry>,
    ) -> Self {
        Self {
            id: Uuid::now_v7().to_string(),
            route: RouteEvidence::capture(session_id, persona, entry),
            // Compare full route observations privately, without exposing route credentials.
            observed_route: entry.map(|entry| crate::sha256_hex(&format!("{entry:?}"))),
        }
    }

    pub(crate) fn matches(&self, observed: &Self) -> bool {
        self.observed_route.is_some() && self.observed_route == observed.observed_route
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct RouteEvidence {
    persona: Option<String>,
    session_id: Option<String>,
    registered_at: Option<String>,
}

impl RouteEvidence {
    pub(crate) fn attempted(entry: &RouteEntry) -> Self {
        Self {
            persona: Some(entry.persona.clone()),
            session_id: Some(
                crate::discovery::route_session_id(&entry.persona, &entry.route).into_owned(),
            ),
            registered_at: (entry.updated_at.unix_millis() != 0)
                .then(|| entry.updated_at.to_string()),
        }
    }

    fn capture(session_id: &str, persona: Option<&str>, entry: Option<&RouteEntry>) -> Self {
        match entry {
            Some(entry) => Self::attempted(entry),
            None => Self {
                persona: persona.map(str::to_owned),
                session_id: Some(session_id.to_owned()),
                registered_at: None,
            },
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Outcome {
    Refused,
    Unconfirmed,
}

#[derive(Debug, Serialize, Deserialize)]
struct Draft {
    id: String,
    version: String,
    registration: Registration,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempted_route: Option<RouteEvidence>,
    outcome: Outcome,
    detail: String,
    prompt: String,
    by: String,
    attachments: Vec<SavedPromptAttachment>,
    created_at: String,
}

impl Draft {
    fn new(
        item: &QueuedOperatorPrompt,
        registration: Registration,
        attempted_route: Option<RouteEvidence>,
        outcome: Outcome,
        detail: &str,
    ) -> Self {
        Self {
            id: item.id.clone(),
            version: Uuid::now_v7().to_string(),
            registration,
            attempted_route,
            outcome,
            detail: detail.into(),
            prompt: item.prompt.clone(),
            by: item.by.clone(),
            attachments: item.attachments.clone(),
            created_at: item.created_at.clone(),
        }
    }
}

fn canonical_if_present(path: &Path) -> io::Result<Option<PathBuf>> {
    match fs::canonicalize(path) {
        Ok(path) => Ok(Some(path)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => match fs::symlink_metadata(path) {
            Err(missing) if missing.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(other) => Err(other),
            // A dangling link or a concurrent change requires another canonical lookup.
            Ok(_) => fs::canonicalize(path).map(Some),
        },
        Err(err) => Err(err),
    }
}

#[derive(Debug)]
pub(crate) struct Recovery {
    store_path: PathBuf,
    dir: PathBuf,
}

impl Recovery {
    /// An absent parent cannot name a physical recovery directory yet.
    pub(crate) fn resolve(store: &Path) -> io::Result<Option<Self>> {
        let store = if store.is_absolute() {
            store.to_path_buf()
        } else {
            std::env::current_dir()?.join(store)
        };
        if let Some(path) = canonical_if_present(&store)? {
            if !fs::metadata(&path)?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Store is not a regular file",
                ));
            }
            return Ok(Some(Self::for_store_path(path)));
        }
        let (Some(parent), Some(name)) = (store.parent(), store.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid Store path",
            ));
        };
        // Path components hide trailing separators and "/." even though the
        // filesystem treats them as directory lookups. Preserve that distinction
        // before binding an absent Store to the reconstructed filename.
        if !store
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Store path must end with a filename",
            ));
        }
        if let Some(path) = canonical_if_present(parent)? {
            return Ok(Some(Self::for_store_path(path.join(name))));
        }
        // ENOENT can also mean a dangling ancestor link. Check each ancestor up
        // to an existing one before treating the destination as simply absent.
        for ancestor in parent.ancestors().skip(1) {
            if canonical_if_present(ancestor)?.is_some() {
                return Ok(None);
            }
        }
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "Store parent identity unavailable",
        ))
    }

    fn for_store_path(store_path: PathBuf) -> Self {
        let mut dir = store_path.as_os_str().to_owned();
        dir.push(".prompt-recovery");
        Self {
            store_path,
            dir: PathBuf::from(dir),
        }
    }

    pub(crate) fn store_path(&self) -> &Path {
        &self.store_path
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub(crate) fn stage(
        &self,
        item: &QueuedOperatorPrompt,
        registration: Registration,
        attempted_route: Option<RouteEvidence>,
        refusal: Option<&str>,
    ) -> io::Result<Attempt<'_>> {
        let unconfirmed_detail = if attempted_route.is_some() {
            "The Hub has no confirmed delivery result. The attempted session may have received the prompt."
        } else {
            "The Hub has no confirmed delivery result. The original session may have received the prompt."
        };
        let draft = match refusal {
            Some(detail) => Draft::new(item, registration, None, Outcome::Refused, detail),
            None => Draft::new(
                item,
                registration,
                attempted_route,
                Outcome::Unconfirmed,
                unconfirmed_detail,
            ),
        };
        if !self.dir.is_dir() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(&self.dir)?;
        }
        let parent = self
            .dir
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        File::open(parent)?.sync_all()?;

        let dir = File::open(&self.dir)?;
        let dest = self.path(&draft.id);
        let tmp = self.dir.join(format!(".{}.tmp", Uuid::now_v7()));
        let file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let placed = (|| {
            // The lock belongs to this inode before publication and stays held through
            // delivery. A second Hub cannot review the draft while the attempt is live.
            file.lock()?;
            let mut lock = LockedDraft(file);
            serde_json::to_writer(&mut lock.0, &draft)?;
            lock.0.sync_all()?;
            fs::hard_link(&tmp, &dest)?;
            if let Err(err) = fs::remove_file(&tmp).and_then(|()| dir.sync_all()) {
                let _ = fs::remove_file(&dest);
                return Err(err);
            }
            Ok::<_, io::Error>(lock)
        })();
        if placed.is_err() {
            let _ = fs::remove_file(tmp);
        }
        Ok(Attempt {
            recovery: self,
            id: draft.id,
            _lock: placed?,
        })
    }

    fn list(&self) -> io::Result<Vec<Draft>> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let mut result = Vec::new();
        for entry in entries {
            let path = entry?.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Some(id) = path
                .file_stem()
                .and_then(|s| s.to_str())
                .and_then(|s| Uuid::parse_str(s).ok())
            else {
                continue;
            };
            if let Some(lock) = Self::open_locked(&path, false)? {
                result.push(Self::read(&lock.0, &id.to_string())?);
            }
        }
        result.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(result)
    }

    fn open_locked(path: &Path, exclusive: bool) -> io::Result<Option<LockedDraft>> {
        let file = match File::options().read(true).write(exclusive).open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let locked = if exclusive {
            file.try_lock()
        } else {
            file.try_lock_shared()
        };
        let lock = match locked {
            Ok(()) => LockedDraft(file),
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(err)) => return Err(err),
        };
        // A reviewer may have opened a version just before someone removed it.
        // Verify the locked inode still names the current draft before using it.
        let current = match fs::metadata(path) {
            Ok(current) => current,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let locked = lock.0.metadata()?;
        Ok((current.dev() == locked.dev() && current.ino() == locked.ino()).then_some(lock))
    }

    fn read(file: &File, id: &str) -> io::Result<Draft> {
        let draft: Draft = serde_json::from_reader(file)?;
        if draft.id != id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "draft ID mismatch",
            ));
        }
        Ok(draft)
    }

    fn remove(&self, id: &str) -> io::Result<()> {
        let dir = File::open(&self.dir)?;
        fs::remove_file(self.path(id))?;
        dir.sync_all()
    }

    fn dismiss(&self, id: &str, review: Review) -> io::Result<bool> {
        let Some(lock) = Self::open_locked(&self.path(id), true)? else {
            return Ok(false);
        };
        let draft = Self::read(&lock.0, id)?;
        if draft.registration.id != review.registration || draft.version != review.version {
            return Ok(false);
        }
        self.remove(id)?;
        Ok(true)
    }
}

pub(crate) struct Attempt<'a> {
    recovery: &'a Recovery,
    id: String,
    _lock: LockedDraft,
}

impl Attempt<'_> {
    // Drop the lock on unconfirmed delivery to expose the same durable evidence.
    pub(crate) fn discard(self) -> io::Result<()> {
        self.recovery.remove(&self.id)
    }
}

struct LockedDraft(File);

impl Drop for LockedDraft {
    fn drop(&mut self) {
        // A concurrently forked child may retain the descriptor until exec.
        // Release the lock even if closing our descriptor is not the last close.
        if let Err(err) = self.0.unlock() {
            eprintln!("hub prompt recovery: failed to unlock draft: {err}");
        }
    }
}

#[derive(Deserialize)]
struct Review {
    registration: String,
    version: String,
}

pub(crate) fn handle(
    state: &HubState,
    authority: &HubAuthority,
    req: &HttpRequest,
    segments: &[&str],
) -> HttpResponse {
    if !authority.is_owner() {
        return HttpResponse::json(403, json!({ "error": "owner access required" }));
    }
    match (req.method.as_str(), segments) {
        ("GET", []) => match state
            .resolve_prompt_recovery()
            .and_then(|recovery| recovery.map_or_else(|| Ok(Vec::new()), Recovery::list))
        {
            Ok(drafts) => HttpResponse::json(200, json!({ "drafts": drafts }))
                .with_header("Cache-Control", "no-store"),
            Err(err) => storage_error(err),
        },
        ("POST", [id, "dismiss"]) => {
            let Ok(id) = Uuid::parse_str(id) else {
                return HttpResponse::json(400, json!({ "error": "invalid draft ID" }));
            };
            let Ok(review) = serde_json::from_slice::<Review>(&req.body) else {
                return HttpResponse::json(
                    400,
                    json!({ "error": "draft registration and version are required" }),
                );
            };
            let id = id.to_string();
            match state.resolve_prompt_recovery().and_then(|recovery| {
                recovery.map_or_else(|| Ok(false), |recovery| recovery.dismiss(&id, review))
            }) {
                Ok(true) => HttpResponse::json(200, json!({ "id": id })),
                Ok(false) => HttpResponse::json(
                    409,
                    json!({ "error": "This draft changed or was dismissed. Review the current drafts." }),
                ),
                Err(err) => storage_error(err),
            }
        }
        _ => HttpResponse::json(404, json!({ "error": "not found" })),
    }
}

pub(crate) fn storage_error(err: io::Error) -> HttpResponse {
    eprintln!("hub prompt recovery: {err}");
    HttpResponse::json(
        500,
        json!({ "error": "Prompt recovery storage is unavailable." }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settled_attempt_is_reviewable_by_another_hub_with_retained_descriptor() {
        let temp = tempfile::tempdir().unwrap();
        let config = crate::HubServerConfig {
            store_path: temp.path().join("store.fls"),
            repo_root: temp.path().to_path_buf(),
            home_override: Some(temp.path().to_path_buf()),
            ..Default::default()
        };
        let sender = HubState::new(config.clone());
        let reviewer = HubState::new(config);
        let owner = HubAuthority::Owner {
            login: "operator".into(),
        };
        let item = QueuedOperatorPrompt::new(
            "session",
            None,
            "prompt".into(),
            "prompt".into(),
            "operator".into(),
            Vec::new(),
        );
        let recovery = sender.prompt_recovery().unwrap();
        let registration = Registration::capture(&item.session_id, None, None);
        let attempt = recovery.stage(&item, registration, None, None).unwrap();
        let retained = attempt._lock.0.try_clone().unwrap();
        let draft: serde_json::Value =
            serde_json::from_slice(&fs::read(recovery.path(&item.id)).unwrap()).unwrap();
        let list = HttpRequest::new("GET", "/api/v1/prompt-recovery");
        let dismiss = HttpRequest::new(
            "POST",
            format!("/api/v1/prompt-recovery/{}/dismiss", item.id),
        )
        .with_json_body(&json!({
            "registration": draft["registration"]["id"],
            "version": draft["version"],
        }));
        let segments = &[item.id.as_str(), "dismiss"];

        assert_eq!(
            handle(&reviewer, &owner, &list, &[]).json_value().unwrap()["drafts"],
            json!([])
        );
        assert_eq!(handle(&reviewer, &owner, &dismiss, segments).status, 409);
        drop(attempt);

        assert_eq!(draft["outcome"], "unconfirmed");
        assert_eq!(
            handle(&reviewer, &owner, &list, &[]).json_value().unwrap()["drafts"],
            json!([draft])
        );
        let stale = HttpRequest::new("POST", &dismiss.path).with_json_body(&json!({
            "registration": draft["registration"]["id"],
            "version": "stale",
        }));
        assert_eq!(handle(&reviewer, &owner, &stale, segments).status, 409);
        assert_eq!(handle(&reviewer, &owner, &dismiss, segments).status, 200);
        assert!(!recovery.path(&item.id).exists());
        drop(retained);
    }

    #[test]
    fn dropping_review_lock_releases_shared_and_exclusive_locks_with_retained_descriptors() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("draft.json");
        File::create(&path).unwrap();
        for exclusive in [false, true] {
            let lock = Recovery::open_locked(&path, exclusive).unwrap().unwrap();
            let retained = lock.0.try_clone().unwrap();
            assert!(Recovery::open_locked(&path, true).unwrap().is_none());
            drop(lock);
            assert!(Recovery::open_locked(&path, true).unwrap().is_some());
            drop(retained);
        }
    }
}
