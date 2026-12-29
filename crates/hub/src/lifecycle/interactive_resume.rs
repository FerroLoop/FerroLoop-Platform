//! Bind recovery to a single prior registration. Neither a persona alias nor
//! the newest conversation on the machine identifies an earlier launch.

use super::*;

fn hold(detail: &str) -> LifecycleError {
    LifecycleError::Conflict(format!(
        "cannot verify conversation continuity: {detail}. Restore the saved registration and retry, or explicitly hand off the session"
    ))
}

pub(super) fn slot_unavailable() -> LifecycleError {
    LifecycleError::Conflict(
        "Host did not admit the conversation resume. The saved launch is unchanged, retry when the slot is available".into(),
    )
}

const REPLY_UNKNOWN: &str = "resume_reply_unknown";
const UNKNOWN_DETAIL: &str = "Host did not confirm the conversation launch. Verify its stream and explicitly hand off the session before retrying";

pub(super) fn check_outcome(record: &HostedSessionRecord) -> Result<(), LifecycleError> {
    if record.stop_reason.as_deref() == Some(REPLY_UNKNOWN) {
        return Err(LifecycleError::Conflict(UNKNOWN_DETAIL.into()));
    }
    Ok(())
}

/// A request may have created a child before the reply was lost. Keep its
/// candidate generation and exclude it from automatic retry and name-based reuse.
pub(super) fn unknown_outcome<T>(
    store: &impl StateStore,
    record: &HostedSessionRecord,
    by: &str,
) -> Result<T, LifecycleError> {
    let mut held = record.clone();
    held.status = STATUS_STOPPED.into();
    held.stop_reason = Some(REPLY_UNKNOWN.into());
    held.launch_prerequisite_detail = Some(UNKNOWN_DETAIL.into());
    held.runtime_spawned = false;
    held.hydration_dispatched = false;
    held.hydration_status = HydrationStatus::Unconfirmed;
    held.updated_at_ms = now_ms();
    persist_hosted_session(store, &held, by)?;
    Err(LifecycleError::Conflict(UNKNOWN_DETAIL.into()))
}

pub(super) fn occupied(
    env: &LifecycleEnv<'_>,
    state: &HostedRespawnState,
    record: &HostedSessionRecord,
) -> Result<String, LifecycleError> {
    let (native, registered) = saved_identity(record, env.route_files().cleanup_paths())?;
    if !registered {
        return Err(hold(
            "occupied slot has no current conversation registration",
        ));
    }
    let target = hosted_tmux_target(&record.vendor, &record.persona);
    let expected = host_session_id_for_target(Some(&target));
    if !record.runtime_spawned
        || record.tmux_target.as_deref() != Some(&target)
        || !state
            .exit_evidence
            .bound_stream(record)
            .is_some_and(|stream| {
                Some(stream.session.as_str()) == expected.as_deref()
                    && env
                        .runtime
                        .owns_writable_host_stream(stream, &record.session_id)
            })
    {
        return Err(hold(
            "occupied slot does not match the original writable Host stream",
        ));
    }
    Ok(native)
}

pub(super) fn native_id(
    record: &HostedSessionRecord,
    files: RouteFiles<'_>,
) -> Result<String, LifecycleError> {
    saved_identity(record, files.cleanup_paths()).map(|(id, _)| id)
}

pub(super) fn saved_identity(
    record: &HostedSessionRecord,
    paths: impl IntoIterator<Item = PathBuf>,
) -> Result<(String, bool), LifecycleError> {
    let generation = record
        .hydration_generation
        .as_deref()
        .filter(|g| is_valid_hydration_generation(g))
        .ok_or_else(|| hold("missing launch generation"))?;
    let mut selected = record.vendor_session_id.clone();
    let mut registered = false;
    for path in paths {
        match path.symlink_metadata() {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(route_file_error("read", &path, error)),
        }
        let routes =
            RouteTable::load_for_write(Some(&path)).map_err(|_| hold("unreadable saved route"))?;
        let Some(entry) = routes.get(&record.persona) else {
            continue;
        };
        if entry.route.canonical_vendor() != canonical_vendor_id(&record.vendor) {
            continue;
        }
        let Some((_, id)) = entry.route.session_identity() else {
            return Err(hold("missing native ID"));
        };
        if entry.registered_hosted_launch(&record.persona) != Some((&record.session_id, generation))
        {
            return Err(hold("route is not registered to this launch"));
        }
        if selected.as_deref().is_some_and(|saved| saved != id) {
            return Err(hold("saved route and session disagree"));
        }
        registered = true;
        selected = Some(id.to_owned());
    }
    selected
        .filter(|id| uuid::Uuid::parse_str(id).is_ok_and(|u| !u.is_nil() && u.to_string() == *id))
        .map(|id| (id, registered))
        .ok_or_else(|| hold("missing native conversation UUID"))
}

/// Only the selected executable supplies the version evidence. A previous
/// launch receipt cannot witness an update that happened between launches.
pub(super) fn prepare(
    env: &LifecycleEnv<'_>,
    request: fl_core::VendorLaunchRequest,
    native: &str,
    adapter: &dyn fl_core::VendorHostAdapter,
) -> Result<fl_core::VendorLaunchPlan, LifecycleError> {
    let capability = adapter
        .interactive_resume()
        .ok_or_else(|| hold("resume unavailable"))?;
    let cli = env
        .vendor_adapter(adapter.vendor_id())
        .ok_or_else(|| hold("no CLI adapter"))?;
    let mut binary = cli.resolve_binary(request.home_dir.as_deref());
    if binary == cli.default_binary() {
        binary = std::env::var_os("PATH")
            .and_then(|path| fl_host_proto::resolve_terminal_executable(&binary, &path))
            .ok_or_else(|| hold("cannot find the selected CLI"))?;
    }
    if !Path::new(&binary).is_absolute() {
        return Err(hold("the selected CLI needs an absolute path"));
    }
    let observed = version(adapter.vendor_id(), Path::new(&binary));
    let resume = fl_core::AttachOrResumeRequest {
        binding: request.binding,
        vendor_session_id: native.to_owned(),
        control_endpoint: None,
        cwd: request.cwd,
        home_dir: request.home_dir,
        persona: Some(request.persona),
        model: request.model,
        thinking_effort: request.thinking_effort,
        remote_control: request.remote_control,
        posture: request.posture,
        auto_approval: request.auto_approval,
        permission_args: request.permission_args,
    };
    capability
        .prepare_interactive_resume(
            &resume,
            &request.initial_prompt,
            &binary,
            observed.as_deref(),
        )
        .map_err(|error| hold(&error.to_string()))
}

#[cfg(target_os = "linux")]
fn version(vendor: &str, binary: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    #[cfg(not(test))]
    let registry = launch_versions::vendor_version_adapters()?;
    #[cfg(test)]
    let registry = fl_vendor_adapter_compat::default_vendor_version_registry();
    let adapter = registry.lookup(vendor)?;
    let probe = adapter.manual_cli_version_probe(binary)?;
    if !binary.is_file() {
        return None;
    }
    let image = std::fs::File::open(binary).ok()?;
    let before = image.metadata().ok()?;
    if !before.is_file() {
        return None;
    }
    let home = tempfile::tempdir().ok()?;
    let mut cmd = std::process::Command::new(binary);
    cmd.arg("--version")
        .env_clear()
        .env("HOME", home.path())
        .env("TMPDIR", home.path())
        .env("PATH", "")
        .envs(probe.env.iter().copied())
        .current_dir(home.path());
    let banner =
        crate::runtime_matrix::run_version_command(cmd, std::time::Duration::from_millis(500))
            .ok()?;
    let after = std::fs::metadata(binary).ok()?;
    let fingerprint = |m: &std::fs::Metadata| (m.dev(), m.ino(), m.ctime(), m.ctime_nsec());
    if fingerprint(&before) != fingerprint(&after) {
        return None;
    }
    (probe.parse)(&banner).map(str::to_owned)
}

#[cfg(not(target_os = "linux"))]
fn version(_: &str, _: &Path) -> Option<String> {
    None
}

#[cfg(all(test, unix))]
pub(super) mod fixture {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    pub(in crate::lifecycle) const NATIVE_ID: &str = "6e833241-5732-466a-9a2a-6d75f5374911";

    pub(in crate::lifecycle) struct Adapter(Option<fl_core::VendorHostAdapterRegistry>);

    impl Drop for Adapter {
        fn drop(&mut self) {
            TEST_HOST_ADAPTER_REGISTRY.replace(self.0.take());
        }
    }

    pub(in crate::lifecycle) fn install(home: &Path) -> Adapter {
        let bin = home.join(".local/bin/agy");
        std::fs::create_dir_all(bin.parent().unwrap()).unwrap();
        std::fs::write(
            &bin,
            "#!/bin/sh\ntest \"$1\" = --version || exit 1\necho 1.6.4\n",
        )
        .unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        Adapter(TEST_HOST_ADAPTER_REGISTRY.replace(Some(
            fl_vendor_adapter_compat::default_vendor_host_adapter_registry(),
        )))
    }

    pub(in crate::lifecycle) fn bind(store: &impl StateStore, session_id: &str) {
        let mut record = get_hosted_session_by_id(store, session_id)
            .unwrap()
            .unwrap();
        record.vendor_session_id = Some(NATIVE_ID.into());
        persist_hosted_session(store, &record, "owner").unwrap();
    }
}
