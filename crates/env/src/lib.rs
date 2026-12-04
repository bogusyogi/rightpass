//! The app's environment owner: the only crate that reads the process environment.

use std::ffi::OsString;

/// The value of one environment variable, read once at the edge by the caller that names it.
pub fn value(name: &str) -> Option<OsString> {
    std::env::var_os(name)
}
