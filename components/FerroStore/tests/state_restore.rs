//! Standalone restore qualification from closed engine-native images.
#![cfg(unix)]

mod state_restore_support;

use fl_store::{FerroStore, RedbStore};
use state_restore_support::{
    copy_native_image, populate_ferro, populate_redb, private_root, verify_restored,
};

#[test]
fn state_restore_standalone_ferro() {
    let root = private_root();
    let source = root.path().join("source.fls");
    let image = root.path().join("image.fls");
    let destination = root.path().join("restored.fls");
    let case = "standalone Ferro Unix import, native image restore";

    let expected = populate_ferro(&source, &root.path().join("s"));
    copy_native_image(case, &source, &image, &destination);
    verify_restored(case, &expected, || FerroStore::open(&destination).unwrap());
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
    verify_restored(case, &expected, || RedbStore::open(&destination).unwrap());
}
