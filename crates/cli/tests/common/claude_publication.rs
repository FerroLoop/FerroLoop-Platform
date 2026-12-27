//! Observe the real CLI's first guarded check in an otherwise idle, private registry.
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

pub fn watch_hook_check(registry: &Path) -> impl FnOnce() {
    let mut lock = registry.as_os_str().to_owned();
    lock.push(".agent-authority.lock");
    let path = CString::new(lock.as_bytes()).unwrap();
    // SAFETY: the fresh descriptor is transferred to File exactly once. The
    // path is NUL-terminated and stays alive through the watch registration.
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    assert!(fd >= 0);
    let mut events = unsafe { File::from_raw_fd(fd) };
    assert!(unsafe { libc::inotify_add_watch(fd, path.as_ptr(), libc::IN_CLOSE_WRITE) } >= 0);
    move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match events.read(&mut [0; 256]) {
                Ok(n) if n > 0 => return,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                other => panic!("assignment guard watch: {other:?}"),
            }
            assert!(
                Instant::now() < deadline,
                "hook did not release its assignment guard"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
