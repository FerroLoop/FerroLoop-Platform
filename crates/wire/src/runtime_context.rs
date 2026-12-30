//! Scoped runtime selection for callers that already own a lifecycle fence.
//! The scope never mutates the environment, and cannot move to another thread.
use fl_host_proto::{HostEndpoint, HostError};
use std::{
    cell::RefCell,
    fs, io,
    marker::PhantomData,
    path::{Path, PathBuf},
    process::Command,
    rc::Rc,
};
#[derive(Clone)]
struct Selection {
    endpoint: HostEndpoint,
    tmux: Option<PathBuf>,
}
thread_local! { static PIN: RefCell<Option<Selection>> = const { RefCell::new(None) }; }
pub struct RuntimeScope(Option<Selection>, PhantomData<Rc<()>>);
impl Drop for RuntimeScope {
    fn drop(&mut self) {
        PIN.with(|pin| *pin.borrow_mut() = self.0.take());
    }
}
/// Caller must own the corresponding native and optional tmux lifecycle fences.
pub fn pin(endpoint: HostEndpoint, tmux: Option<PathBuf>) -> RuntimeScope {
    RuntimeScope(
        PIN.with(|pin| pin.replace(Some(Selection { endpoint, tmux }))),
        PhantomData,
    )
}
pub fn pinned_endpoint() -> Option<HostEndpoint> {
    PIN.with_borrow(|pin| pin.as_ref().map(|pin| pin.endpoint.clone()))
}
pub fn host_endpoint() -> Result<HostEndpoint, HostError> {
    pinned_endpoint().map_or_else(HostEndpoint::discover, Ok)
}
/// A native-only owner cannot fall back to an unfenced tmux server.
pub fn tmux_command(binary: &Path) -> Result<Command, String> {
    let mut command = Command::new(binary);
    PIN.with_borrow(|pin| {
        if let Some(pin) = pin {
            let socket = pin
                .tmux
                .as_ref()
                .ok_or("tmux runtime is not covered by the lifecycle fence")?;
            command.arg("-S").arg(socket);
        }
        Ok(command)
    })
}

// Keep discovery and native ownership checks in the same configured vendor home.
thread_local! { static VENDOR_HOME: RefCell<Option<PathBuf>> = const { RefCell::new(None) }; }

pub struct VendorHomeScope(Option<PathBuf>, PhantomData<Rc<()>>);

impl Drop for VendorHomeScope {
    fn drop(&mut self) {
        VENDOR_HOME.with(|home| *home.borrow_mut() = self.0.take());
    }
}

pub fn pin_vendor_home(home: &Path) -> VendorHomeScope {
    VendorHomeScope(
        VENDOR_HOME.with(|current| current.replace(Some(home.to_path_buf()))),
        PhantomData,
    )
}

pub(crate) fn vendor_home() -> Option<PathBuf> {
    VENDOR_HOME
        .with_borrow(|home| home.clone())
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
}

/// Exclusive control of one native conversation through submission or reset finalization.
#[must_use = "dropping the guard releases native control"]
#[derive(Debug)]
pub struct NativeControlGuard(fs::File);

impl Drop for NativeControlGuard {
    fn drop(&mut self) {
        // A concurrent fork can retain the open file description until exec.
        // Explicitly unlock it so the next owner need not wait for that close.
        let _ = self.0.unlock();
    }
}

/// Acquire the shared Hub/Wire conversation lock without waiting.
pub fn try_acquire_native_control(native_id: &str) -> io::Result<NativeControlGuard> {
    try_lock_native_control(native_id).map(NativeControlGuard)
}

/// Acquire the raw conversation lock. Prefer [`try_acquire_native_control`]
/// for scoped ownership. Raw callers must explicitly unlock before closing
/// if another process could inherit the open file description.
pub fn try_lock_native_control(native_id: &str) -> io::Result<fs::File> {
    #[cfg(feature = "wire-test-isolation")]
    let fixture_root =
        crate::test_isolation::fixture_root().filter(|_| crate::test_isolation::is_enabled());
    let home = VENDOR_HOME.with_borrow(|home| home.clone());
    #[cfg(feature = "wire-test-isolation")]
    let home = home.or_else(|| fixture_root.map(Path::to_path_buf));
    let home = home
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from))
        .filter(|home| home.is_absolute())
        .ok_or_else(|| io::Error::other("no absolute native runtime home"))?;
    // Use a fixed path below the selected home so different XDG settings do not
    // split synchronization for the same native session. Keep lock inodes stable.
    let directory = home.join(".local/state/fl/native-control-locks");
    #[cfg(feature = "wire-test-isolation")]
    if fixture_root.is_some() {
        let existing = directory
            .ancestors()
            .find(|ancestor| ancestor.exists())
            .ok_or_else(|| io::Error::other("native control fixture home is missing"))?;
        crate::test_isolation::ensure_fixture(&existing.join("native-control-locks"))?;
    }
    fl_store::private::create_private_dir_all(&directory)?;
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() {
        return Err(io::Error::other(
            "native control lock directory is not a directory",
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(io::Error::other(
                "native control lock directory must be owner-only",
            ));
        }
    }
    let key = fl_core::state::hosted_native_control_slug(native_id);
    let path = directory.join(key);
    #[cfg(feature = "wire-test-isolation")]
    if fixture_root.is_some() {
        crate::test_isolation::ensure_fixture(&path)?;
    }
    let file = fl_store::private::open_private_lock(&path)?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
        Err(fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_control_unlocks_with_shared_file_description() {
        let tmp = tempfile::TempDir::new().unwrap();
        let _home = pin_vendor_home(tmp.path());
        let native = "native-control-test";
        let owner = try_acquire_native_control(native).unwrap();
        // Model a concurrent fork retaining the open description until exec.
        let _alias = owner.0.try_clone().unwrap();
        assert_eq!(
            try_lock_native_control(native).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(owner);
        let _next = try_acquire_native_control(native).unwrap();
    }
}
