//! subd library: everything the binary and the Tauri UI share.

pub mod backup;
pub mod check;
pub mod config;
pub mod engine;
pub mod format;
pub mod fsutil;
pub mod lock;
pub mod logging;
pub mod metrics;
pub mod model;
pub mod parse;
pub mod registry;
pub mod server;
pub mod xray;

#[cfg(test)]
mod tests;
