fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let enabled = u8::from(cfg!(feature = "host-integrations"));
    println!("cargo::metadata=host_integrations={enabled}");
}
