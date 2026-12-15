//! Optional cooperative decoding controls for callers inspecting untrusted
//! archives. The original APIs retain their upstream behavior.

use crate::Result;

/// Called before each expensive derivation and between archive/bag operations.
/// A work value of zero is a cancellation/deadline checkpoint. Positive values
/// conservatively account for hash iterations, derived output blocks, and
/// salt/password block lengths. `u64::MAX` denotes an unsupported cost model
/// (currently scrypt); bounded callers should reject it.
pub trait DecodeControl {
    fn check(&mut self, work: u64) -> Result<()>;
}

pub(crate) struct Uncontrolled;
impl DecodeControl for Uncontrolled {
    fn check(&mut self, _: u64) -> Result<()> {
        Ok(())
    }
}

pub(crate) fn repeated_hash_work(rounds: u32, output_blocks: usize, salt_bytes: usize, password_bytes: usize) -> u64 {
    u64::from(rounds)
        .saturating_mul(output_blocks as u64)
        .saturating_mul(1 + salt_bytes.div_ceil(64) as u64 + password_bytes.div_ceil(64) as u64)
}
