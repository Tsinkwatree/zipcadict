//! zipper — Archive password cracking library.
//!
//! Provides the core cracking engine with format-specific implementations
//! for 7z, RAR5, and ZIP (AES) archives.

pub mod cli;
pub mod crypto;
pub mod dict;
pub mod engine;
pub mod format;
pub mod reporter;
