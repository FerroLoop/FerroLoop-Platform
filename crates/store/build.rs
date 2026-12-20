//! Stamps the build with the commit, the dirty flag and the build time. The logic is the
//! shared, tested `crates/core/build/stamp.rs`.

#[path = "../core/build/stamp.rs"]
mod stamp;

fn main() {
    // Stamp the path dependencies selected when building this package.
    // `crates/core/tests/build_stamp.rs` checks the list against Cargo's resolution.
    stamp::emit(&[".", "../../components/FerroHost/contracts", "../core"]);
}
