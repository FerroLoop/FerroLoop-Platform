//! Standalone restore qualification from closed engine-native images.
#![cfg(unix)]

mod state_restore_support;

use fl_store::{FerroStore, RedbStore};
use state_restore_support::{
    copy_native_image, populate_ferro, populate_redb, private_root, verify_restored,
};
use std::{fs, os::unix::net::SocketAddr};

#[test]
fn state_restore_standalone_ferro() {
    let root = private_root();
    let mut data = root.path().to_path_buf();
    if SocketAddr::from_pathname(data.join("s")).is_ok() {
        data.push("long-data-directory-".repeat(7));
        fs::create_dir(&data).unwrap();
    }
    assert!(
        SocketAddr::from_pathname(data.join("s")).is_err(),
        "fixture data path must exceed the Unix socket address limit"
    );
    let source = data.join("source.fls");
    let image = data.join("image.fls");
    let destination = data.join("restored.fls");
    let case = "standalone Ferro Unix import, native image restore";

    let expected = populate_ferro(&source);
    copy_native_image(case, &source, &image, &destination);
    verify_restored(case, &expected, &source, &destination, |path| {
        FerroStore::open(path).unwrap()
    });
}

#[test]
fn state_restore_standalone_redb() {
    let root = private_root();
    let source = root.path().join("source.redb");
    let image = root.path().join("image.redb");
    let destination = root.path().join("restored.redb");
    let case = "standalone redb embedded import, native image restore";

    let expected = populate_redb(&source);
    copy_native_image(case, &source, &image, &destination);
    verify_restored(case, &expected, &source, &destination, |path| {
        RedbStore::open(path).unwrap()
    });
}
