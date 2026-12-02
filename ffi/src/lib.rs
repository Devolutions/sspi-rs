#![allow(clippy::missing_safety_doc)]
#![allow(clippy::print_stdout)]
#![allow(non_snake_case)]
#![deny(unsafe_op_in_unsafe_fn)]
#![deny(
    clippy::indexing_slicing,
    reason = "crate decodes untrusted network data, we handle out-of-bounds access explicitly"
)]

#[macro_use]
extern crate tracing;

#[cfg(feature = "dpapi")]
#[deny(unsafe_op_in_unsafe_fn)]
pub mod dpapi;
pub mod logging;
pub mod network_client;
pub mod sspi;
mod utils;
#[cfg(feature = "scard")]
pub mod winscard;
