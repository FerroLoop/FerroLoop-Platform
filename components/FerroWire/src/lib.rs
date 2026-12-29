//! Standalone FerroWire entry point. The platform owns route identity, transport,
//! delivery and receipt state. The local modules keep the original request and
//! peer frame constructors for consumers of the standalone package.

pub use platform_wire as platform;
pub use platform_wire::{dispatcher, identity, ws};

pub mod daemon;
pub mod peer;
