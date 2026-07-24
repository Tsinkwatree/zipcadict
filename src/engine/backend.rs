//! Computation backend abstraction.
//!
//! Currently only `CpuBackend` is implemented.
//! `GpuBackend` (CUDA/OpenCL) is reserved for future use via this same trait.

use crate::format::{ArchiveCracker, CryptoParams};

/// A backend that can batch-verify passwords against an archive's crypto params.
///
/// # Extension point
///
/// To add GPU support later, implement this trait for a `GpuBackend` struct
/// that offloads KDF + AES operations to CUDA/OpenCL kernels.
pub trait CrackBackend: Send + Sync {
    /// Batch-verify a chunk of passwords.
    ///
    /// Returns `Some(password)` if a match is found, `None` otherwise.
    fn batch_verify(
        &self,
        cracker: &dyn ArchiveCracker,
        params: &CryptoParams,
        passwords: &[String],
    ) -> Option<String>;

    /// Human-readable backend name.
    fn name(&self) -> &'static str;
}

/// CPU-based backend: runs `try_password` sequentially per password.
/// Leverages rayon for coarse-grained parallelism at the work-queue level.
pub struct CpuBackend;

impl CrackBackend for CpuBackend {
    fn batch_verify(
        &self,
        cracker: &dyn ArchiveCracker,
        params: &CryptoParams,
        passwords: &[String],
    ) -> Option<String> {
        for pwd in passwords {
            if cracker.try_password(params, pwd.as_bytes()) {
                return Some(pwd.clone());
            }
        }
        None
    }

    fn name(&self) -> &'static str {
        "CPU"
    }
}
