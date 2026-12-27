//! Durable operator drafts. Only the live call that recorded a draft may submit it.
//! Recovery lists and dismisses evidence without consulting current routes.

use std::fs::{self, File, TryLockError};
use std::io;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use fl_wire::identity::{RouteEntry, VendorRoute};
use serde::{Deserialize, Serialize};
use serde_json::json;
use uuid::Uuid;

use crate::{
    HttpRequest, HttpResponse, HubAuthority, HubState, QueuedOperatorPrompt, SavedPromptAttachment,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Registration {
    pub(crate) id: String,
    persona: Option<String>,
    session_id: String,
    registered_at: Option<String>,
    #[serde(skip)]
    observed_route: Option<String>,
}

impl Registration {
    pub(crate) fn capture(
        session_id: &str,
        persona: Option<&str>,
        entry: Option<&RouteEntry>,
    ) -> Self {
        let Some(entry) = entry else {
            return Self {
                id: Uuid::now_v7().to_string(),
                persona: persona.map(str::to_owned),
                session_id: session_id.to_owned(),
                registered_at: None,
                observed_route: None,
            };
        };
        let native_id = match &entry.route {
            VendorRoute::Agy {
                conversation_id, ..
            } => conversation_id,
            VendorRoute::Codex { thread_id, .. } => thread_id,
            VendorRoute::Claude { session_id, .. }
            | VendorRoute::Muse { session_id, .. }
            | VendorRoute::Grok { session_id, .. } => session_id,
            VendorRoute::Webhook { .. } => session_id,
        };
        // Keep the comparison private. The recovery API receives an item-local token,
        // together with the original session fields, and never exposes route credentials.
        let observed_route = crate::sha256_hex(&format!("{entry:?}"));
        Self {
            id: Uuid::now_v7().to_string(),
            persona: Some(entry.persona.clone()),
            session_id: native_id.to_owned(),
            registered_at: (entry.updated_at.unix_millis() != 0)
                .then(|| entry.updated_at.to_string()),
            observed_route: Some(observed_route),
        }
    }

    pub(crate) fn matches(&self, observed: &Self) -> bool {
        self.observed_route.is_some() && self.observed_route == observed.observed_route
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
        outcome: Outcome,
        detail: &str,
    ) -> Self {
        Self {
            id: item.id.clone(),
            version: Uuid::now_v7().to_string(),
            registration,
            outcome,
            detail: detail.into(),
            prompt: item.prompt.clone(),
            by: item.by.clone(),
            attachments: item.attachments.clone(),
            created_at: item.created_at.clone(),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Recovery {
    dir: PathBuf,
}

impl Recovery {
    pub(crate) fn new(store: &Path) -> Self {
        let mut dir = store.as_os_str().to_owned();
        dir.push(".prompt-recovery");
        Self {
            dir: PathBuf::from(dir),
        }
    }

    fn path(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub(crate) fn stage(
        &self,
        item: &QueuedOperatorPrompt,
        registration: Registration,
        refusal: Option<&str>,
    ) -> io::Result<Attempt<'_>> {
        let draft = match refusal {
            Some(detail) => Draft::new(item, registration, Outcome::Refused, detail),
            None => Draft::new(
                item,
                registration,
                Outcome::Unconfirmed,
                "The Hub has no confirmed delivery result. The original session may have received the prompt.",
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
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        let placed = (|| {
            // The lock belongs to this inode before publication and stays held through
            // delivery. A second Hub cannot review the draft while the attempt is live.
            file.lock()?;
            serde_json::to_writer(&mut file, &draft)?;
            file.sync_all()?;
            fs::hard_link(&tmp, &dest)?;
            if let Err(err) = fs::remove_file(&tmp).and_then(|()| dir.sync_all()) {
                let _ = fs::remove_file(&dest);
                return Err(err);
            }
            Ok::<_, io::Error>(())
        })();
        if placed.is_err() {
            let _ = fs::remove_file(tmp);
        }
        placed?;
        Ok(Attempt {
            recovery: self,
            id: draft.id,
            _lock: file,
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
            if let Some(file) = Self::open_locked(&path, File::try_lock_shared)? {
                result.push(Self::read(&file, &id.to_string())?);
            }
        }
        result.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(result)
    }

    fn open_locked(
        path: &Path,
        lock: fn(&File) -> Result<(), TryLockError>,
    ) -> io::Result<Option<File>> {
        let file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        match lock(&file) {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Ok(None),
            Err(TryLockError::Error(err)) => return Err(err),
        }
        // A reviewer may have opened a version just before someone removed it.
        // Verify the locked inode still names the current draft before using it.
        let current = match fs::metadata(path) {
            Ok(current) => current,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err),
        };
        let locked = file.metadata()?;
        Ok((current.dev() == locked.dev() && current.ino() == locked.ino()).then_some(file))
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
        let Some(file) = Self::open_locked(&self.path(id), File::try_lock)? else {
            return Ok(false);
        };
        let draft = Self::read(&file, id)?;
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
    _lock: File,
}

impl Attempt<'_> {
    // Drop the lock on unconfirmed delivery to expose the same durable evidence.
    pub(crate) fn discard(self) -> io::Result<()> {
        self.recovery.remove(&self.id)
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
        ("GET", []) => match state.prompt_recovery.list() {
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
            match state.prompt_recovery.dismiss(&id, review) {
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
