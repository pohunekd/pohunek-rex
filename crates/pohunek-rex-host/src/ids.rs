//! The IDs the bridge reports to Rex.
//!
//! Rex parses a session, window, block and layer ID as a UUID, while Pohunek
//! IDs look like `s-01a2…`. Every Rex ID is therefore derived from the Pohunek
//! ID with a fixed 128-bit hash, so the same Pohunek session keeps the same Rex
//! ID across a bridge restart (Rex restores the panes it saved). The value is a
//! version 4 UUID only in shape: the bits are a hash, not random, and two
//! kinds never collide because the kind is part of the input.

/// Derive the Rex session ID of a Pohunek session.
pub fn session_uuid(pohunek_id: &str) -> String {
    uuid("session", pohunek_id)
}

/// Derive the Rex window ID of a Pohunek session.
pub fn window_uuid(pohunek_id: &str) -> String {
    uuid("window", pohunek_id)
}

/// Derive the Rex block ID of a Pohunek session.
pub fn block_uuid(pohunek_id: &str) -> String {
    uuid("block", pohunek_id)
}

/// Derive the Rex layer ID of a Pohunek session.
pub fn layer_uuid(pohunek_id: &str) -> String {
    uuid("layer", pohunek_id)
}

fn uuid(kind: &str, seed: &str) -> String {
    let (mut high, mut low) = hash128(kind, seed);
    // Shape the value as a version 4 UUID, so every UUID parser accepts it.
    high = (high & !0xF000) | 0x4000;
    low = (low & !0xC000_0000_0000_0000) | 0x8000_0000_0000_0000;
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        high >> 32,
        (high >> 16) & 0xFFFF,
        high & 0xFFFF,
        low >> 48,
        low & 0xFFFF_FFFF_FFFF,
    )
}

/// FNV-1a 64 twice, with two offset bases, for 128 bits of stable hash.
fn hash128(kind: &str, seed: &str) -> (u64, u64) {
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut first: u64 = 0xcbf2_9ce4_8422_2325;
    let mut second: u64 = 0x9e37_79b9_7f4a_7c15;
    for byte in kind.bytes().chain(b":".iter().copied()).chain(seed.bytes()) {
        first ^= u64::from(byte);
        first = first.wrapping_mul(PRIME);
        second ^= u64::from(byte);
        second = second.wrapping_mul(PRIME);
        second = second.rotate_left(7);
    }
    (
        first ^ second.rotate_left(19),
        second ^ first.rotate_left(29),
    )
}
