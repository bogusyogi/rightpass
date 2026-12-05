//! The Windows glue. Everything with a decision in it lives in the portable modules; this only moves bytes between the
//! OS and them. All `unsafe` in the crate is under this module (every other file forbids it), each block is a pointer
//! read, a COM call, a CNG call or a call into the run-time bound plugin API, and each has a SAFETY comment. `hello`
//! and `register` hold none.

pub mod bcrypt;
pub mod com;
pub mod ffi;
pub mod hello;
pub mod register;
pub mod server;
