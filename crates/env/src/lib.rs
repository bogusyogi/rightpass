//! The app's environment owner: the only crate that reads the process environment.

use std::ffi::OsString;
use std::path::PathBuf;

/// The value of one environment variable, read once at the edge by the caller that names it.
pub fn value(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}

/// One environment variable read as a path.
pub fn path(name: &str) -> Option<PathBuf> {
    value(name).map(PathBuf::from)
}

/// Whether Cargo built the calling package with `feature` on. For build scripts, which see features only this way.
pub fn cargo_feature(feature: &str) -> bool {
    let name = format!("CARGO_FEATURE_{}", feature.to_uppercase().replace('-', "_"));
    value(&name).is_some()
}
