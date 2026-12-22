//! Fuzz target for `discv5::packet::PacketKind::decode` (Kind A, round-trip).
//!
//! Oracle from projects/discv5/README.md: interpret the input as
//! `kind = input[0] % 3`, `auth = &input[1..]`; an error from
//! `PacketKind::decode(kind, auth)` returns; otherwise encode, decode again
//! and require the value to survive, require `is_whoareyou()` to agree with
//! the kind byte, and require `Display` not to panic.

use discv5::packet::PacketKind;
use std::slice;
use std::sync::Once;
use std::sync::atomic::{AtomicU64, Ordering};

static TOTAL: AtomicU64 = AtomicU64::new(0);
static REACHED: AtomicU64 = AtomicU64::new(0);
static STATS_ONCE: Once = Once::new();

extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

extern "C" fn print_stats() {
    if std::env::var_os("FFUZZ_STATS").is_some() {
        let total = TOTAL.load(Ordering::Relaxed);
        let reached = REACHED.load(Ordering::Relaxed);
        let ratio = if total == 0 {
            0.0
        } else {
            100.0 * reached as f64 / total as f64
        };
        eprintln!("packet_kind_decode: reached {reached}/{total} inputs ({ratio:.2}%)");
    }
}

fn init_stats() {
    STATS_ONCE.call_once(|| unsafe {
        atexit(print_stats);
    });
}

/// Deterministic `getrandom` for std's HashMap hasher (rust.md trap 8): the
/// input path has no real randomness, and a fixed seed keeps coverage
/// identical from process to process. Linked with `-Wl,-u,getrandom`.
#[no_mangle]
pub extern "C" fn getrandom(buf: *mut u8, len: usize, _flags: u32) -> isize {
    if len == 0 {
        return 0;
    }
    let bytes = unsafe { slice::from_raw_parts_mut(buf, len) };
    for (i, b) in bytes.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    len as isize
}

#[no_mangle]
pub extern "C" fn LLVMFuzzerTestOneInput(data: *const u8, size: usize) -> i32 {
    init_stats();
    TOTAL.fetch_add(1, Ordering::Relaxed);
    let data = if size == 0 {
        &[][..]
    } else {
        // SAFETY: the engine hands over `size` readable bytes at `data`.
        unsafe { slice::from_raw_parts(data, size) }
    };

    round_trip(data);
    0
}

fn round_trip(data: &[u8]) {
    // Contract: any kind byte is accepted (unknown kinds return Err), and
    // authdata is arbitrary bytes. Clamp the kind to the three documented
    // packet kinds as README's Oracle prescribes; an empty input still calls
    // decode with kind 0 and empty authdata so every input reaches the call.
    let (kind, auth) = if data.is_empty() {
        (0u8, &[][..])
    } else {
        (data[0] % 3, &data[1..])
    };

    REACHED.fetch_add(1, Ordering::Relaxed);
    let Ok(v) = PacketKind::decode(kind, auth) else {
        // Contract: malformed authdata is legitimately rejected.
        return;
    };

    // Contract: only decoded Handshake values are passed to encode; their
    // field lengths come from u8 size prefixes, so they fit the u8 prefixes
    // encode writes. Assert it rather than silently truncating.
    if let PacketKind::Handshake {
        id_nonce_sig,
        ephem_pubkey,
        ..
    } = &v
    {
        assert!(
            id_nonce_sig.len() <= u8::MAX as usize,
            "decoded id_nonce_sig length {} exceeds u8::MAX",
            id_nonce_sig.len()
        );
        assert!(
            ephem_pubkey.len() <= u8::MAX as usize,
            "decoded ephem_pubkey length {} exceeds u8::MAX",
            ephem_pubkey.len()
        );
    }

    let enc = v.encode();
    let k: u8 = (&v).into();
    let v2 = PacketKind::decode(k, &enc).expect("re-encoded authdata must decode");
    assert_eq!(v, v2, "round trip changed the PacketKind value");
    assert_eq!(
        v.is_whoareyou(),
        kind == 1,
        "is_whoareyou() disagrees with the decoded kind byte"
    );
    let _ = format!("{v}");
}
