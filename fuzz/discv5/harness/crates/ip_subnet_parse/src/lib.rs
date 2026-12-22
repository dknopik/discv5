//! Fuzz target for `discv5::IpSubnet::from_str` (Kind A, round-trip and
//! invariant oracle) plus the readers and collections in `subnet.rs`.
//!
//! Oracle and Compare are the ones pinned in projects/discv5/README.md.

use discv5::permit_ban::{IpSubnet, SubnetMap, SubnetSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::slice;
use std::str::FromStr;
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
        eprintln!("ip_subnet_parse: reached {reached}/{total} inputs ({ratio:.2}%)");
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

    check(data);
    0
}

fn is_ipv4_translated(ip: &Ipv6Addr) -> bool {
    matches!(
        ip.segments(),
        [0x64, 0xff9b, 0, 0, 0, 0, _, _] | [0x64, 0xff9b, 1, ..]
    )
}

fn expected_source_prefix_len(ip: IpAddr, requested: u8) -> u8 {
    match ip {
        IpAddr::V4(_) => Ipv4Addr::BITS as u8,
        IpAddr::V6(v6)
            if v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unique_local()
                || is_ipv4_translated(&v6) =>
        {
            Ipv6Addr::BITS as u8
        }
        IpAddr::V6(_) => requested.min(Ipv6Addr::BITS as u8),
    }
}

fn check(data: &[u8]) {
    // Contract: from_str takes any &str and rejects invalid input with Err.
    // Interpret the bytes as 7-bit ASCII and split at the first newline; every
    // input reaches the parse call (even an empty one, whose cidr is "").
    let ascii: String = data.iter().map(|&b| char::from(b & 0x7f)).collect();
    let (cidr, ip_text) = match ascii.split_once('\n') {
        Some((cidr, rest)) => (cidr, Some(rest)),
        None => (ascii.as_str(), None),
    };

    REACHED.fetch_add(1, Ordering::Relaxed);
    let Ok(v) = IpSubnet::from_str(cidr) else {
        // Contract: invalid IP or prefix is legitimately rejected.
        return;
    };

    // (1) Display writes canonical `network/prefix_len` and must re-parse.
    let display = v.to_string();
    let v2 = IpSubnet::from_str(&display).expect("Display output must re-parse");
    assert_eq!(v, v2, "Display round trip changed the IpSubnet value");

    // (2) network/prefix invariants.
    let network = v.network();
    let prefix_len = v.prefix_len();
    assert_eq!(
        IpSubnet::new(network, prefix_len),
        Ok(v),
        "IpSubnet::new(network, prefix_len) must reproduce the parsed subnet"
    );
    match network {
        IpAddr::V4(_) => assert!(
            prefix_len <= Ipv4Addr::BITS as u8,
            "IPv4 prefix length {prefix_len} exceeds 32"
        ),
        IpAddr::V6(_) => assert!(
            prefix_len <= Ipv6Addr::BITS as u8,
            "IPv6 prefix length {prefix_len} exceeds 128"
        ),
    }
    assert!(
        v.contains(&network),
        "subnet must contain its own network address"
    );

    // (3) Checks against ip_text when it is a valid IP address.
    if let Some(ip_text) = ip_text {
        if let Ok(ip) = ip_text.parse::<IpAddr>() {
            let same = IpSubnet::new(ip, prefix_len) == Ok(v);
            assert_eq!(
                v.contains(&ip),
                same,
                "contains(ip) must agree with IpSubnet::new(ip, prefix_len) == Ok(v)"
            );

            let host_len = match ip {
                IpAddr::V4(_) => Ipv4Addr::BITS as u8,
                IpAddr::V6(_) => Ipv6Addr::BITS as u8,
            };
            let host = IpSubnet::host(ip);
            assert_eq!(
                host,
                IpSubnet::new(ip, host_len).expect("host prefix is in range"),
                "IpSubnet::host(ip) must be the full-length prefix"
            );
            assert!(host.contains(&ip), "host subnet must contain ip");

            let requested = prefix_len.min(Ipv6Addr::BITS as u8);
            let source = IpSubnet::source(ip, requested);
            assert!(source.contains(&ip), "source subnet must contain ip");
            let expected_len = expected_source_prefix_len(ip, requested);
            assert_eq!(
                source.prefix_len(),
                expected_len,
                "IpSubnet::source has the wrong documented prefix length"
            );
            assert_eq!(
                source,
                IpSubnet::new(ip, expected_len).expect("source prefix is in range"),
                "IpSubnet::source is not the canonical subnet with its prefix length"
            );

            // (4) SubnetMap: the most specific inserted subnet is returned.
            let mut map: SubnetMap<u8> = SubnetMap::new();
            assert_eq!(
                map.insert(v, 0),
                None,
                "fresh SubnetMap insert must return None"
            );
            let prev = map.insert(host, 1);
            if host == v {
                assert_eq!(
                    prev,
                    Some(0),
                    "re-inserting the same subnet must return the old value"
                );
            } else {
                assert_eq!(prev, None, "inserting a distinct subnet must return None");
            }
            let (found, value) = map.lookup(&ip).expect("host subnet must be found");
            assert_eq!(
                found, &host,
                "SubnetMap::lookup must return the most specific inserted subnet"
            );
            assert_eq!(*value, 1, "SubnetMap::lookup returned the wrong value");

            // SubnetSet: insert/contains must agree with exact-subnet semantics.
            let mut set = SubnetSet::new();
            assert!(set.insert(v), "first insert of v must report true");
            assert!(
                !set.insert(v),
                "second insert of the same subnet must report false"
            );
            assert!(
                set.contains(&network),
                "set must contain v's network address"
            );
            assert_eq!(
                set.contains(&ip),
                v.contains(&ip),
                "set with only v must contain ip exactly when v contains ip"
            );
            let inserted_host = set.insert(host);
            assert_eq!(
                inserted_host,
                host != v,
                "SubnetSet::insert must report false only when the exact subnet was present"
            );
            assert!(set.contains(&ip), "set with v and host must contain ip");
        }
    }
}
