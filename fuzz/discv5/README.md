# discv5

## Intake

| Fact | Value |
|---|---|
| Name | `discv5` |
| Repository URL | https://github.com/dknopik/discv5 |
| Pinned commit | `91d61d05e2141c043ef893de7eadc7123a46a6cb` |
| Language | `rust` (Cargo.toml: edition 2024, crate `discv5` 0.12.0) |
| On OSS-Fuzz? | No |

Evidence:

```sh
$ cat build/src/COMMIT
91d61d05e2141c043ef893de7eadc7123a46a6cb
$ curl -s -o /dev/null -w '%{http_code}\n' https://github.com/google/oss-fuzz/tree/master/projects/discv5
404
$ grep -n 'edition\|^version' build/src/discv5/Cargo.toml | head -2
4:edition = "2024"
5:version = "0.12.0"
```

The supplied checkout has no `.git` directory (`git -C build/src/discv5 rev-parse HEAD`
fails with "not a git repository"); the pinned commit is recorded in `build/src/COMMIT`
above and was not re-cloned.

## T1. Pinned checkout

The checkout is `build/src/discv5`. Its VCS metadata was stripped by the workspace, so
the commit is proved by `build/src/COMMIT`:

```sh
$ cat build/src/COMMIT
91d61d05e2141c043ef893de7eadc7123a46a6cb
```

## T2. Already fuzzed

none found

Evidence:

```sh
$ cd build/src/discv5 && grep -rlE 'LLVMFuzzerTestOneInput|func Fuzz[A-Z]\w*\(f \*testing\.F\)|fuzz_target!' .
# no output, exit 1
$ ls -d fuzz fuzzing .clusterfuzzlite tests/fuzz 2>/dev/null
# no output, exit 2
```

Note: `src/kbucket/bucket.rs` and `src/kbucket/key.rs` contain `quickcheck` property
tests for the internal `KBucket` and `Key` distance. They are unit/property tests, not a
fuzzing harness, and `kbucket` is not a candidate below.

## T3. Code map

Largest source groups (excluding `*_test.rs`, `tests.rs`, `*/tests/*`, `*/benches/*`,
`*/target/*`; the two `test.rs` files and `examples/` are test/example code and are not
listed as groups):

1. `kbucket/` (3177 lines: `kbucket.rs`, `bucket.rs`, `entry.rs`, `filter.rs`, `key.rs`):
   Kademlia routing table; module doc: "routing table as used by a single peer
   participating in a Kademlia DHT", entry point `KBucketsTable`.
2. `service/` (3022 lines: `service.rs`, `ip_vote.rs`, `connectivity_state.rs`,
   `network.rs`, `query_info.rs`): "The Discovery v5 protocol" service logic — routing,
   queries, external-IP voting/connectivity, peer network classification.
3. `handler/` (2549 lines: `handler/mod.rs`, `session.rs`, `crypto/mod.rs`,
   `crypto/ecdh.rs`, `active_requests.rs`, `request_call.rs`): protocol handler,
   handshake/session state machine, challenge/session crypto and message dispatch.
4. `socket/` (1784 lines: `socket/mod.rs`, `recv.rs`, `send.rs`, `filter/mod.rs`,
   `filter/rate_limiter.rs`, `filter/cache.rs`, `filter/config.rs`): UDP socket tasks,
   packet send/receive, inbound packet filter and rate limiter.
5. `query_pool/` (1507 lines: `query_pool.rs`, `peers/closest.rs`,
   `peers/predicate.rs`, `peers.rs`): "Peer selection strategies for queries in the form
   of iterator-like state machines"; closest/predicate queries and query pool.
6. `packet/mod.rs` (947 lines): raw UDP packet definitions, header/authdata
   encode/decode, AES-CTR header masking, `PacketKind` authdata codec.
7. `rpc.rs` (899 lines): RPC request/response message types and their RLP encode/decode.
8. `discv5.rs` (781 lines): main `Discv5` public API/struct, start/stop, queries,
   events and permit/ban helpers.
9. `config.rs` + `ipmode.rs` + `node_info.rs` (926 lines): configuration parameters,
   `IpMode` socket/ENR address selection, and public node contact/address types.
10. `subnet.rs` + `permit_ban.rs` (788 lines): IPv4/IPv6 CIDR subnet parsing/display,
    `SubnetMap`/`SubnetSet`, IPv6 source-subnet handling and `PermitBanList`.

Evidence (file sizes used for the grouping):

```sh
$ cd build/src/discv5 && find . -name '*.rs' ! -path '*/tests/*' ! -path '*/benches/*' \
  ! -path '*/target/*' ! -name 'tests.rs' ! -name '*_test.rs' ! -name 'test_*.rs' \
  | xargs wc -l | sort -n | tail -40
# see the 40 files in the command output; module docs read for the descriptions above
```

## T4. Candidates

Searches run from `build/src/discv5`:

- Kind A decoders: `grep -rnE 'fn (decode|from_bytes|parse|deserialize|read_from)\b' --include=*.rs .` and `grep -rnE 'impl.*(Decodable|Deserialize|FromStr)' --include=*.rs .`.
- Kind B untrusted input: `grep -rnE 'impl.*(Read|AsyncRead)|fn handle_\w+|TcpStream|from_slice' --include=*.rs src`.
  The `from_slice` hits are all `copy_from_slice` in non-test source (not parsing) and
  are excluded; test files and `examples/` are excluded.
- Kind C: searched the repository for reference/naive/slow/spec/vectors/fixtures and
  `testdata`/`vectors` dirs (only comments and reference *tests* exist, no second
  implementation or vector directory); searched outside the project for independent
  implementations of the discv5 wire format: `reth-discv5` (`reth_discv5::wire`,
  Rust, docs version 2.12.1, repository paradigmxyz/reth), go-ethereum
  `p2p/discover/v5wire` (Go), and the specification `ethereum/devp2p`
  `discv5/discv5-wire.md`. These give Kind C candidates for packet/RPC codecs; none
  were found for `IpSubnet`.

| # | file:line | function | kind | status |
|---|---|---|---|---|
| 1 | `src/packet/mod.rs:206` | `PacketKind::decode` | A (decode/encode round-trip) | kept |
| 2 | `src/packet/mod.rs:432` | `Packet::decode` | A (decode/encode round-trip) | dropped: private API (`Packet` and `Packet::decode` are `pub(crate)`), not callable from the harness crate; its authdata parse is `PacketKind::decode` (#1) |
| 3 | `src/rpc.rs:25` | `RequestId::decode` | A (decode/encode round-trip) | not kept: score 5 |
| 4 | `src/rpc.rs:341` | `Message::decode` | A (decode/encode round-trip) | dropped: module `rpc` is `pub(crate)` and `Message`/`Message::decode` are not re-exported, so the harness cannot call it |
| 5 | `src/subnet.rs:166` | `IpSubnet::from_str` | A (`FromStr`/`Display` round-trip) | kept |
| 6 | `src/handler/mod.rs:466` | `Handler::handle_request_timeout` | B (untrusted input) | dropped: private async handler method over internal timed-out request state; no byte entry point (the bytes are parsed before state is created) |
| 7 | `src/handler/mod.rs:630` | `Handler::handle_challenge` | B (untrusted input) | dropped: private async handler method requiring a live Handler, matching active request and runtime state |
| 8 | `src/handler/mod.rs:842` | `Handler::handle_auth_message` | B (untrusted input) | dropped: private async handler method requiring a live challenge/session, local key and Handler state |
| 9 | `src/handler/mod.rs:1084` | `Handler::handle_message` | B (untrusted input) | dropped: private async handler method requiring a live session and Handler state |
| 10 | `src/handler/mod.rs:1149` | `Handler::handle_decrypted_message` | B (untrusted input) | dropped: private async handler method; takes already-decrypted bytes and dispatches parsed `Message` into Handler state (its parse is the private `Message::decode`, #4) |
| 11 | `src/handler/mod.rs:1228` | `Handler::handle_response` | B (untrusted input) | dropped: private async handler method taking a parsed `Response` and matching live active-request state |
| 12 | `src/socket/recv.rs:154` | `RecvHandler::handle_inbound` | B (untrusted input) | dropped: reject — performs UDP socket I/O (`UdpSocket`) and is a private async task; packet parse is `Packet::decode` (private) / `PacketKind::decode` (#1) |
| 13 | `src/service.rs:615` | `Service::handle_rpc_request` | B (untrusted input) | dropped: private service method taking a parsed `Request` and mutating routing/query state |
| 14 | `src/service.rs:688` | `Service::handle_rpc_response` | B (untrusted input) | dropped: private service method taking a parsed `Response` and mutating query/routing state |
| 15 | `src/service.rs:917` | `Service::handle_ip_vote_from_pong` | B (untrusted input) | dropped: private service method taking `NodeId`/`SocketAddr` values and mutating timed IP-vote state; no byte parser |
| 16 | `src/packet/mod.rs:206` | `PacketKind::decode` (differential vs `reth-discv5` wire) | C (differential) | not kept: score 8 (tie-break to #1: same parser, easier self-contained seeds) |
| 17 | `src/rpc.rs:341` | `Message::decode` (differential vs `reth-discv5` message) | C (differential) | dropped: the project side `Message::decode` is private (#4) and cannot be called by the harness |

## T5. Six questions per candidate

### 1. `src/packet/mod.rs:206` `PacketKind::decode` — A

1. **Input.** `kind: u8` plus `auth_data: &[u8]`; both are straight bytes from the
   wire. The harness passes a kind byte and the remaining input slice directly.
2. **Reachability.** `PacketKind::decode` is called at `src/packet/mod.rs:502` by
   `Packet::decode`, called at `src/socket/recv.rs:205` by `RecvHandler::handle_inbound`
   in the recv task, spawned by `Socket::new` from the Handler/Service started by the
   public `Discv5::start`. Endpoint: UDP network handler, unauthenticated → 3.
3. **Complexity.** Own file `src/packet/mod.rs` is 947 lines (it calls `NodeId::parse`
   and `Enr::decode`, both in external `enr`/`alloy-rlp` dependencies); 947 < 1000 → 2.
4. **Oracle.** Same file has the inverse `PacketKind::encode` (and
   `From<&PacketKind> for u8`, `is_whoareyou`, `Display`), so a round-trip oracle exists
   → 3. Outside search (Kind C): `reth-discv5` `reth_discv5::wire::decode_packet` and
   go-ethereum `p2p/discover/v5wire` implement the same packet framing; `reth` leaves
   the handshake record as raw bytes rather than decoding an ENR, so a direct
   differential would need to ignore ENR validity; `ethereum/devp2p/discv5/discv5-wire.md`
   is the spec. The project's own round-trip is sufficient for #1; differential is #16.
5. **Rejects.** Greps over `src/packet/mod.rs`: `rand::random` at lines 299, 320, 343,
   366, 368, 783–806 (packet constructors and tests, **not** on the decode/encode path);
   no `static mut`/`lazy_static!`/`OnceLock`/`thread_local!`, no `Instant::now`/`SystemTime`,
   no thread spawn, no `HashMap`/`HashSet`, no file/socket I/O. None on path → no reject.
6. **Contract.** Wire parser: `kind` must be one of the three packet kinds 0/1/2
   (documented by branches; unknown values return `Err(PacketError::UnknownPacket)`);
   authdata length rules: kind 0 exactly 32 bytes, kind 1 exactly 24 bytes, kind 2 at
   least 34 bytes with byte 32 = signature length and byte 33 = ephemeral key length
   (documented/inferred from the code); trailing bytes after an optional ENR in a
   kind-2 handshake are ignored by `Enr::decode` (inferred from the code, important for
   choosing value-not-byte comparison). `PacketKind::encode` is infallible, returns a
   `Vec<u8>`, and only values decoded from bytes (whose sig/key lengths are ≤255) are
   encoded by the harness. No other caller preconditions, no global state, no
   ownership/free obligations (documented/inferred).

### 2. `src/packet/mod.rs:432` `Packet::decode` — A

1. **Input.** `src_id: &NodeId` (local node id, 32 bytes), `protocol_identity:
   ProtocolIdentity` (6+2 bytes), `data: &[u8]` packet bytes. The bytes are passed
   directly, but the local key/identity are caller-chosen library parameters.
2. **Reachability.** Called at `src/socket/recv.rs:205` in `RecvHandler::handle_inbound`
   ← recv task ← `Socket::new` ← Handler/Service ← public `Discv5::start`; UDP network
   handler, unauthenticated → 3.
3. **Complexity.** `src/packet/mod.rs` 947 lines → 2.
4. **Oracle.** Inverse `Packet::encode(&self, dst_id: &NodeId)` in the same file, with
   `Packet::decode` returning `(Packet, authenticated_data)`; a decode→encode→decode
   round-trip is available → 3. Outside search: `reth-discv5::wire::decode_packet` and
   go-ethereum `v5wire` cover the same full packet wire format; see #16 for why no
   differential target was kept.
5. **Rejects.** Same file greps as #1: `rand::random` only in constructors/tests, not on
   `decode`/`encode` path; no globals/time/threads/maps/I/O on path → no reject.
6. **Contract.** `src_id` is the local 32-byte node id whose first 16 bytes are the
   AES-CTR key; `data` must be 63..=1280 bytes (`MIN_PACKET_SIZE` =
   16+23+24 = 63, `MAX_PACKET_SIZE` = 1280; documented constants/inferred bounds), static
   header must decrypt to the configured `protocol_id`/`protocol_version` and authdata
   size must fit; caller owns the returned vectors. However `Packet` and `Packet::decode`
   are `pub(crate)` (see `src/lib.rs:108`, `pub mod packet` only exports `PacketKind`,
   `ProtocolIdentity`, nonce types), so an external harness cannot call this function;
   dropped for being private, and its inner byte parser #1 is kept.

### 3. `src/rpc.rs:25` `RequestId::decode` — A

1. **Input.** `Vec<u8>` bytes directly.
2. **Reachability.** Called at `src/rpc.rs:360` inside `Message::decode`, which is
   called at `src/handler/mod.rs:1150` (`handle_decrypted_message`) after session
   decryption ← `handle_message` / `handle_auth_message` ← `process_inbound_packet` ←
   Handler task ← network peer with an established session (authenticated peer) → 2.
3. **Complexity.** It only checks `data.len() > 8` and returns the `Vec` unchanged: thin
   glue over std `Vec`, no hand-written parser; own file `src/rpc.rs` is 899 lines but
   the input's path through `RequestId::decode` does not exercise that code → 1
   (thin-glue rule).
4. **Oracle.** Inverse is the identity conversion `From<RequestId> for Vec<u8>` and
   `as_bytes()` (`src/rpc.rs:17-41`); decode is just a length check, so the only
   invariant is the documented/inferred 8-byte maximum; round-trip is tautological →
   asserted invariant 2. Outside search: `reth_discv5::wire::RequestId::new` also
   enforces `MAX_SIZE = 8`; go-ethereum `v5wire` request IDs are 8-byte integers;
   differential adds nothing to a 4-line length check.
5. **Rejects.** `src/rpc.rs`: `rand::random` at line 33 is in `RequestId::random`, not
   `decode`; no globals/time/threads/maps/I/O on path → no reject.
6. **Contract.** `RequestId::decode` requires no caller state; accepts any `Vec<u8>`
   length 0..=8 and returns `Err(DecoderError::Custom("Invalid ID length"))` for >8
   (code comment/test documents discv5's 8-byte request-id limit, inferred from spec);
   caller owns the returned `RequestId`.

### 4. `src/rpc.rs:341` `Message::decode` — A

1. **Input.** `&[u8]` plaintext bytes (message type byte followed by one RLP list);
   passed straight from the wire after session decryption.
2. **Reachability.** Called at `src/handler/mod.rs:1150` in
   `handle_decrypted_message` ← `handle_auth_message`/`handle_message` ←
   `process_inbound_packet` ← Handler task ← network peer with session → 2.
3. **Complexity.** Own file `src/rpc.rs` 899 lines (calls `RequestId::decode` and
   `alloy_rlp` decoders; includes request/response encoder/reader code) → 2.
4. **Oracle.** Same file has `Message::encode` (`Request::encode`/`Response::encode`),
   plus readers `Response::match_request`, `msg_type`; decode→encode→decode
   round-trip exists → 3. Outside search: `reth_discv5::wire::Message::decode`/`encode`
   implements the same RPC message codec (and decodes NODES records lazily through
   `Records::into_decoded`), go-ethereum `v5wire` implements it too, spec
   `ethereum/devp2p/discv5-wire.md` defines it; project side is private, so no
   differential target (#17).
5. **Rejects.** `src/rpc.rs`: `rand::random` line 33 (`RequestId::random`) is not on
   `Message::decode`'s path; no globals/time/threads/Wait/IO on path; `HashMap` none →
   no reject.
6. **Contract.** Wire parser, caller requirements: none (arbitrary bytes; malformed RLP
   or invalid type/distances/ID length returns `Err(DecoderError)`). Documented in code
   (max request-id 8 bytes, distances ≤256, PONG port non-zero, IPv6 IPv4-mapped
   canonicalized, exact payload length/no trailing data). `Message::decode` is
   `pub(crate)` (`src/lib.rs:111`), and `Message` is not re-exported; not callable from
   an external harness → dropped.

### 5. `src/subnet.rs:166` `IpSubnet::from_str` — A

1. **Input.** `&str` (CIDR notation `ip/prefix` or bare address); harness derives the
   string from input bytes (split into CIDR and optional IP text).
2. **Reachability.** `FromStr` has no production caller in the repository (`grep -rn
   'parse::<IpSubnet>'` hits only `src/permit_ban.rs:243` test). It is a public API
   (`pub use permit_ban::{... IpSubnet ...}` → `crate::IpSubnet`) for operator/config
   code constructing permit/ban entries; chain ends at public API/config, local
   operator → 1.
3. **Complexity.** Own file `src/subnet.rs` 540 lines (calls `IpSubnet::new`/`host` in
   the same file and `std::net` parsing; also contains `SubnetMap`/`SubnetSet`) → 2.
4. **Oracle.** `impl fmt::Display for IpSubnet` in the same file gives a canonical
   `IpSubnet` value round-trip; `IpSubnet::new/host/contains/source` and
   `SubnetMap`/`SubnetSet` are readers in the same file → round-trip 3. Outside search
   (Kind C): no independent CIDR/subnet implementation found; `std::net::IpAddr`
   parsing is the standard library (already fuzzed) and does not implement the
   project's CIDR split/prefix normalization or `IpSubnet` type; no differential target.
5. **Rejects.** `src/subnet.rs`: `HashMap` at lines 8, 197, 268 is inside `SubnetMap`
   (lookup by exact key / `BTreeMap` iteration by prefix length; `SubnetMap::iter`
   returns HashMap order, so a harness must not compare multi-entry iteration order);
   no globals/time/threads/rand/I/O → no reject. `IpSubnet::from_str` path itself is
   pure; sorting/avoiding iteration order in the harness handles the map.
6. **Contract.** FromStr accepts either bare `ip` or `ip/prefix_len`; IP parsed by
   `std::net::IpAddr` (IPv4/IPv6), prefix length must be 0..=32 for IPv4 and 0..=128
   for IPv6 (documented in `IpSubnet::new` doc); invalid IP/prefix returns `Err`;
   host bits are always zeroed; bare address becomes host subnet (/32 or /128)
   (documented). `Display` writes canonical `network/prefix_len`; `contains` and
   `IpSubnet::source` special-case loopback/link-local/unique-local/NAT64 prefixes
   (documented in `source` doc); `SubnetMap` `lookup` returns the most specific
   containing subnet (documented) and `iter` has no order guarantee (documented).

### 6. `src/handler/mod.rs:466` `Handler::handle_request_timeout` — B

1. **Input.** `NodeAddress` + `ActiveRequest` internal structs (no bytes); bytes/parsed
   data arrive upstream in `handle_decrypted_message`.
2. **Reachability.** Called at `src/handler/mod.rs:374` from the Handler event loop's
   timer heat (`active_requests` expiry) ← `Handler::start` ← service task; trigger is
   internal timer/own state, not peer bytes → 0/1.
3. **Complexity.** `handler/mod.rs` 1479 + `active_requests.rs` 204 + related request
   state files >1000 → 3.
4. **Oracle.** No inverse or second implementation of request-timeout state machine;
   oracle is crash/panic only → 1. Outside search: `reth-discv5`/go-ethereum implement
   their own service state machines but not a differential of this handler.
5. **Rejects.** `handler/mod.rs`: `HashMap`/`HashMapDelay` fields at 214/216/218 and
   `Instant::now()` at 1443/1447; timeout depends on wall clock and mutable Handler
   state; private method not reachable without constructing a live Handler task →
   state/nondeterministic; dropped.
6. **Contract.** Private async `Handler` method; inferred requirements: active request
   exists for `node_address` and matches timeout, Handler running on a tokio runtime;
   no public API, no documented external contract.

### 7. `src/handler/mod.rs:630` `Handler::handle_challenge` — B

1. **Input.** `SocketAddr`, `MessageNonce`, `enr_seq: u64`, `ChallengeData` (63-byte
   value captured from a WHOAREYOU packet); decoded packet fields, not raw bytes.
2. **Reachability.** Called at `src/handler/mod.rs:400` from
   `process_inbound_packet` ← Handler task ← UDP network → WHOAREYOU packet from anyone
   (unauthenticated), though it requires a matching active request → 3.
3. **Complexity.** `handler/mod.rs` 1479 + `handler/session.rs` 306 +
   `handler/crypto/mod.rs` 425 + `packet/mod.rs` 947 + `node_info.rs` 203 +
   `request_call.rs` 122 > 1000 → 3.
4. **Oracle.** No inverse/second implementation of the challenge state machine; only
   crash/panic → 1. Outside search: no independent differential for handler state;
   reth/go-ethereum have their own service state machines, not this API.
5. **Rejects.** `handler/mod.rs`: mutable `HashMap`/`HashMapDelay` request/challenge
   state (214–218), `rand::random` in `send_challenge` (609), `Instant::now` unban
   (1443/1447); challenge state cannot be reset externally; private async method →
   state/nondeterministic; dropped.
6. **Contract.** Private async `Handler` method; inferred: `request_nonce` must match
   an active request's nonce, `src_address` must equal the request's node socket, no
   handshake already sent, Handler must own local key/ENR/protocol identity and runtime;
   documented only internally.

### 8. `src/handler/mod.rs:842` `Handler::handle_auth_message` — B

1. **Input.** `NodeAddress`, `MessageNonce`, `id_nonce_sig: &[u8]`,
   `ephem_pubkey: &[u8]`, `enr_record: Option<Enr>`, ciphertext `&[u8]`,
   `authenticated_data: &[u8]`. The slices are bytes off the wire, but the function is
   inside a private stateful Handler and needs a challenge/session context.
2. **Reachability.** Called at `src/handler/mod.rs:418` from
   `process_inbound_packet` ← Handler task ← UDP network; handshake packet from anyone
   (unauthenticated until signature verified) → 3.
3. **Complexity.** Same handler/session/crypto/packet/node_info set >1000 → 3.
4. **Oracle.** Crash/panic only (crypto verification returns bool/Result, no inversion
   API); → 1. Outside search: reth/go-ethereum implement handshake cryptography but no
   independent differential predicate for this Handler method.
5. **Rejects.** `handler/mod.rs` state fields (HashMap/HashMapDelay 214–218), `rand`
   line 609 in send_challenge, `Instant::now` 1443/1447; `handler/session.rs` has
   `rand::random` lines 89/95/281 on encryption/nonce paths, `handler/crypto/mod.rs`
   line 56 random ephemeral key generation; global local key/session state and crypto
   randomness are on the handshake path; private async method → state/nondeterministic;
   dropped.
6. **Contract.** Private async `Handler` method; inferred: an active challenge must
   exist for `node_address`; `enr_record` or the active challenge must supply a remote
   ENR whose `node_id` equals `node_address.node_id`; signature must verify against
   that public key and challenge data; ciphertext must decrypt under derived session
   keys; Handler owns local key, node id and runtime; no documented public contract.

### 9. `src/handler/mod.rs:1084` `Handler::handle_message` — B

1. **Input.** `NodeAddress`, `MessageNonce`, ciphertext `&[u8]`,
   `authenticated_data: &[u8]`; bytes are off the wire, but the method requires a live
   session in `Handler::sessions`.
2. **Reachability.** Called at `src/handler/mod.rs:434` from
   `process_inbound_packet` ← Handler task ← UDP network; message packet from anyone,
   but decrypts only with an existing session → 3 (entry call) / effectively
   authenticated peer for payload.
3. **Complexity.** `handler/mod.rs` 1479 + `handler/session.rs` 306 +
   `handler/crypto/mod.rs` 425 + `packet/mod.rs` 947 >1000 → 3.
4. **Oracle.** Crash/panic only; `Session::decrypt_message` returns `Result<Vec<u8>,
   Error>` and `handle_decrypted_message` is private; no inverse/second impl for
   handler dispatch → 1. Outside search: no independent handler state machine
   differential.
5. **Rejects.** `HashMap` session/request state (214–218), `Instant::now` (1443/1447),
   `rand` in encryption paths (`session.rs` 89/95/281); private async method with
   mutable Handler state and tokio runtime → state/nondeterministic; dropped.
6. **Contract.** Private async `Handler` method; inferred: if a session exists it must
   be keyed by `node_address`, ciphertext length ≥16, GCM authentication with
   `authenticated_data` and session key must succeed; if no session, Handler sends a
   WHOAREYOU; Handler owns session table/service channel/runtime.

### 10. `src/handler/mod.rs:1149` `Handler::handle_decrypted_message` — B

1. **Input.** `NodeAddress` + `message: &[u8]`, the decrypted RPC bytes; the first
   function that parses those bytes is `Message::decode` (private, #4).
2. **Reachability.** Called at `src/handler/mod.rs:1127` from `handle_message` (after
   session decryption) and at :946 from `handle_auth_message` (after handshake decrypt)
   → authenticated peer, 2.
3. **Complexity.** `handler/mod.rs` 1479 + `rpc.rs` 899 + `service.rs`/handler state
   >1000 → 3.
4. **Oracle.** Crash/panic only; parse step has `Message::decode`/`encode` pair but is
   private; no second implementation of the dispatch reader → 1. Outside search:
   reth/go-ethereum cover RPC message codec, not this dispatch method.
5. **Rejects.** `handler/mod.rs` state/maps/Instant/rand as above; `rpc.rs` `rand`
   line 33 in `RequestId::random` not on decode, but Handler state is mutable and
   private; takes parsed `Message`, dispatches into `service_send` and active request
   state; not externally callable → dropped (state/private).
6. **Contract.** Private async `Handler` method; inferred: must receive bytes decrypted
   with the peer's session; `Message::decode` errors are logged/ignored; responses must
   match sessions/active requests; Handler/service channel/runtime required; no public
   contract. Its byte parser is #4 (also private), so no separate target can call it.

### 11. `src/handler/mod.rs:1228` `Handler::handle_response` — B

1. **Input.** `NodeAddress` + parsed `Response` (id/body/ENRs); not bytes. First byte
   parse is `Message::decode` (#4).
2. **Reachability.** Called at `src/handler/mod.rs:1221` from
   `handle_decrypted_message` ← authenticated network peer → 2.
3. **Complexity.** `handler/mod.rs` 1479 + `active_requests.rs` 204 +
   `request_call.rs` 122 + `service.rs` 1773 >1000 → 3.
4. **Oracle.** Crash/panic only; no inverse or independent implementation of response
   matching → 1. Outside search: reth/go-ethereum implement own query state machines,
   no differential for this method.
5. **Rejects.** Handler mutable state/maps (214–218), `Instant::now` (1443/1447),
   `rand` send path (609); private async method → state/private; dropped.
6. **Contract.** Private async `Handler` method; inferred: response must match an
   active request by id/node address; multi-response `total` handling mutates
   `remaining_responses`; Handler owns active request table/service channel/runtime.

### 12. `src/socket/recv.rs:154` `RecvHandler::handle_inbound` — B

1. **Input.** `SocketAddr`, `usize` length, `&mut [u8]` packet buffer from UDP recv;
   raw bytes, but function reads/writes `UdpSocket` state and calls private
   `Packet::decode`.
2. **Reachability.** Called at `src/socket/recv.rs:135`/`:139` from the recv task
   loop ← `RecvHandler::spawn` ← `Socket::new` ← Handler/Service ← public `Discv5::start`;
   UDP network handler, unauthenticated → 3.
3. **Complexity.** `recv.rs` 255 + `packet/mod.rs` 947 + `socket/filter/mod.rs` 387 +
   `rate_limiter.rs` 439 + `cache.rs` 110 + `config.rs` 22 + `subnet.rs` 540 +
   `node_info.rs` 203 >1000 → 3.
4. **Oracle.** Crash/timeout/network behavior; `Packet::decode` round-trip is not here;
   no inverse for recv handler → 1. Outside search: reth/go-ethereum have UDP socket
   loops, but no harness-level differential (would require network I/O).
5. **Rejects.** `src/socket/recv.rs`: `UdpSocket` at lines 10, 50–51, 60–62 and
   `recv_from`/socket reads in the task loop; `HashMap` expected-responses at 54/66;
   `socket/filter/cache.rs` and `rate_limiter.rs` use `Instant::now` (cache lines
   54/67/91; rate_limiter 219/277/298); network I/O on input path is a reject rule and
   private async task → dropped.
6. **Contract.** Private async `RecvHandler` method; inferred: runs on tokio runtime,
   owns UDP sockets, buffers are sized by caller, `HandleInbound` parses packet with
   local node id/protocol identity, applies filter/rate limits and expected-response
   state; no public contract.

### 13. `src/service.rs:615` `Service::handle_rpc_request` — B

1. **Input.** `NodeAddress` + parsed `Request`; bytes were already parsed by private
   `Message::decode` (#4) in Handler. No byte input.
2. **Reachability.** Called at `src/service.rs:384` from the Service event loop ←
   Handler output ← authenticated network peer → 2.
3. **Complexity.** `service.rs` 1773 + `kbucket.rs` 1070 + `bucket.rs` 1463 +
   `query_pool.rs` 293 + query peer files >1000 → 3.
4. **Oracle.** Crash/panic/invariant only; no inverse/second implementation of
   service request logic → 1. Outside search: reth/go-ethereum service implementations
   are stateful, no differential API matching this method.
5. **Rejects.** `service.rs`: `FnvHashMap`/`HashMap`/`HashSet` state (190–206 sections),
   `Instant::now` at 761/783; `service/ip_vote.rs` `HashMap`/`Instant::now` (41–106),
   `service/connectivity_state.rs` `HashSet`/`Instant::now` (27–182), `query_pool.rs`
   `FnvHashMap`/`Instant::now` (48/133), global `PERMIT_BAN_LIST` in `discv5.rs`; state
   mutable and not externally resettable; private Service method → dropped.
6. **Contract.** Private `Service` method; inferred: requires started Service with
   config/ENR/routing table/Handler channels; mutates queries/routing/IP votes; no
   public contract.

### 14. `src/service.rs:688` `Service::handle_rpc_response` — B

1. **Input.** `NodeAddress` + parsed `Response`; no bytes.
2. **Reachability.** Called at `src/service.rs:387` from Service event loop ←
   authenticated network peer → 2.
3. **Complexity.** `service.rs` + `kbucket.rs`/`bucket.rs`/`query_pool` >1000 → 3.
4. **Oracle.** Crash/panic/invariant only; no inverse/differential → 1. Outside search:
   same as #13, no independent differential.
5. **Rejects.** Same service state/timing/global/permit-ban hits as #13; private method
   → dropped.
6. **Contract.** Private `Service` method; inferred: response must correlate with
   active request/query, alters routing table/connectivity/IP votes; requires running
   Service/Handler; no public contract.

### 15. `src/service.rs:917` `Service::handle_ip_vote_from_pong` — B

1. **Input.** `NodeId`, `voter: SocketAddr`, `socket: SocketAddr`; typed values derived
   from a PONG response, not bytes.
2. **Reachability.** Called at `src/service.rs:874` from PONG handling in Service
   event loop ← authenticated peer PONG → 2.
3. **Complexity.** `service.rs` 1773 + `service/ip_vote.rs` 617 +
   `service/network.rs` 231 + `service/connectivity_state.rs` 271 >1000 → 3.
4. **Oracle.** Crash/panic/invariant (majority vote) only; no inverse/differential
   implementation → 1. Outside search: reth/go-ethereum external IP voting is
   service-specific, no differential target.
5. **Rejects.** `service/ip_vote.rs` `HashMap`/`Instant::now` lines 41–106,
   `connectivity_state.rs` line 80/82/99 etc; mutable timed state; private Service
   method → dropped.
6. **Contract.** Private `Service` method; inferred: voting requires an active
   vote-duration window and network classification, only updates when local ENR/
   configuration permits, requires running Service; no public contract.

### 16. `src/packet/mod.rs:206` `PacketKind::decode` (differential vs `reth-discv5` wire) — C

1. **Input.** Same as #1: `(kind: u8, auth_data: &[u8])`; the differential harness
   would also construct a full masked UDP datagram for `reth_discv5::wire::decode_packet`
   (or compare after wrapping authdata), so both sides receive the same split.
2. **Reachability.** Same as #1 → 3.
3. **Complexity.** `packet/mod.rs` 947 lines → 2.
4. **Oracle.** Differential: compare decoded values/acceptance against
   `reth_discv5::wire` (`decode_packet` / `Message`), with errors agreeing; outside
   search found `reth-discv5` 2.12.1 (paradigmxyz/reth, Rust), go-ethereum
   `p2p/discover/v5wire` (Go), and spec `ethereum/devp2p/discv5-wire.md`; `reth`
   parses the handshake record as raw bytes and does not decode/verify the ENR, so
   normalization would have to ignore ENR validity; oracle 3.
5. **Rejects.** Same file greps as #1; no globals/time/threads/maps/I/O on decode path →
   no reject (modulo external reth dependency determinism).
6. **Contract.** Same as #1; differential harness would need to mask a full packet
   for reth (16-byte IV + static header AES-CTR, local `HeaderMask`), add ciphertext
   padding for message/handshake, and normalize the ENR raw record field; `reth`'s
   header/protocol-id checks are outside `PacketKind::decode`'s input contract.
   Not kept: score 8, tie with #1; #1 has the project's own inverse and test
   vectors as seeds, while this needs a heavy `reth-discv5` dependency and ENR
   normalization.

### 17. `src/rpc.rs:341` `Message::decode` (differential vs `reth-discv5` message) — C

1. **Input.** `&[u8]` plaintext bytes; reth side takes the same plaintext bytes via
   `reth_discv5::wire::Message::decode`.
2. **Reachability.** Same as #4 → 2.
3. **Complexity.** `rpc.rs` 899 lines → 2.
4. **Oracle.** Differential against `reth_discv5::wire::Message::decode`/`Message::encode`
   (outside search: reth-discv5 Rust, go-ethereum v5wire, spec); errors agree, success
   compares normalized message fields; reth does not decode NODES records until
   `Records::into_decoded` and uses its own `Distances` dedup/truncate rules, requiring
   normalization; oracle 3.
5. **Rejects.** Same `rpc.rs` grep as #4; `rand` line 33 is `RequestId::random`, not on
   decode path → no reject.
6. **Contract.** Same as #4; project `Message::decode` is in private `pub(crate) mod
   rpc` and `Message` is not re-exported, so the harness cannot call the project side
   at all; dropped for private API.

## T6. Score and keep

Scores use reachability + complexity + oracle from T5:

| # | candidate | reach | complexity | oracle | total | decision |
|---|---|---|---|---|---|---|
| 1 | `PacketKind::decode` (A) | 3 | 2 | 3 | 8 | kept: `packet_kind_decode` |
| 5 | `IpSubnet::from_str` (A) | 1 | 2 | 3 | 6 | kept: `ip_subnet_parse` |
| 16 | `PacketKind::decode` (C, reth) | 3 | 2 | 3 | 8 | not kept: score 8 (tie-break to #1: same parser, easier seeds and no heavy external dependency) |
| 3 | `RequestId::decode` (A) | 2 | 1 | 2 | 5 | not kept: score 5 (thin length-only check; coverage of `rpc.rs` would not be meaningful) |
| 2 | `Packet::decode` (A) | 3 | 2 | 3 | 8 | dropped: private API |
| 4 | `Message::decode` (A) | 2 | 2 | 3 | 7 | dropped: private API |
| 6–15 | handler/service/recv methods (B) | 0–3 | 3 | 1 | ≤7 | dropped: private/stateful/async and/or network I/O (details in T4/T5) |
| 17 | `Message::decode` (C, reth) | 2 | 2 | 3 | 7 | dropped: project side private |

Every candidate row in `## Candidates` is marked kept/dropped/not kept.

## T7. Pin the oracle down

### `packet_kind_decode`

Oracle: Parse the input as `kind = input[0] % 3`, `auth = &input[1..]`. If
`PacketKind::decode(kind, auth)` returns `Err`, return (rejecting garbage is correct).
On `Ok(v)`: (1) `let enc = v.encode();` must not panic; (2) `let k: u8 = (&v).into();`
and `let v2 = PacketKind::decode(k, &enc).expect("re-encoded authdata must decode");`;
(3) `assert_eq!(v, v2);` using `PacketKind`'s value equality; (4)
`v.is_whoareyou()` must equal `kind == 1`; (5) formatting `v` via `Display` must not
panic; (6) for `Handshake`, field lengths `id_nonce_sig.len()` and
`ephem_pubkey.len()` must fit the `u8` size prefixes written by `encode` (they do by
construction of decode, and reading the fields must not panic). Any panic, failed
`expect`, failed equality, or reader disagreement is a bug.

Compare: Compare decoded `PacketKind` values, never the input bytes or re-encoded
bytes. The authdata format is not canonical: a handshake decode decodes one optional
`Enr` from the bytes after the ephemeral key and ignores any trailing bytes, and an
`Enr` RLP encoding accepted by `enr::Enr::decode` may not be byte-identical after
re-encoding (the `Enr` value's `PartialEq` is the compared value). All variant fields
are compared: `Message { src_id }`, `WhoAreYou { id_nonce, enr_seq }`,
`Handshake { src_id, id_nonce_sig, ephem_pubkey, enr_record }`. No fields are ignored;
no floats, nil-vs-empty slices/maps, or map iteration order are involved.

### `ip_subnet_parse`

Oracle: Interpret input bytes as ASCII (`b & 0x7f` as a char; every input reaches the
parse call), split at the first `'\n'` into `cidr` and optional `ip_text`. Call
`IpSubnet::from_str(cidr)`: `Err` is legitimate rejection and returns. On `Ok(v)`:
(1) `let s = v.to_string();` then `let v2 = IpSubnet::from_str(&s).expect("Display must re-parse");`
and `assert_eq!(v, v2)`; (2) `v.network()` and `v.prefix_len()` must satisfy
`IpSubnet::new(v.network(), v.prefix_len()) == Ok(v)`, `prefix_len <= 32` for IPv4
or `<= 128` for IPv6, and `v.contains(&v.network())`; (3) if `ip_text` parses as
`std::net::IpAddr` to `ip`, then `v.contains(&ip)` must equal
`(IpSubnet::new(ip, v.prefix_len()) == Ok(v))`, `IpSubnet::host(ip)` must equal
`IpSubnet::new(ip, 32-or-128)` and contain `ip`, and
`IpSubnet::source(ip, v.prefix_len().min(128))` must contain `ip` and have the
documented prefix length (host length for IPv4 or loopback/link-local/unique-local/
NAT-translated IPv6, otherwise the clamped requested prefix); (4) insert `v` and
`IpSubnet::host(ip)` into a fresh `SubnetMap` and call `lookup(&ip)`: it must return
the most specific inserted subnet; `SubnetSet` insert/contains must agree. Any panic,
failed `expect`, or failed assertion is a bug.

Compare: Compare decoded `IpSubnet` values (`Eq`), never input strings/bytes or
Display output as strings. The input text is not canonical: host bits are zeroed
(`192.0.2.77/24` == `192.0.2.0/24`), a bare address means /32 or /128, IPv6 has many
spellings, and leading zeros in a prefix length are accepted by `u8` parsing. No
fields are ignored (network address and prefix length are both compared); no floats.
`SubnetMap::iter` has no order guarantee (`HashMap` per prefix length), so the harness
compares only single-key `lookup`/`contains` results, not iteration order.

## T8. Files regex

- `packet_kind_decode`: `discv5(-[0-9a-f]+/[0-9a-f]+)?/src/packet/mod\.rs$`
- `ip_subnet_parse`: `discv5(-[0-9a-f]+/[0-9a-f]+)?/src/subnet\.rs$`

The optional `-<hash>/<rev>` prefix matches cargo's git-checkout layout in the builder
(`.../git/checkouts/discv5-<hash>/<rev>/src/...`) while the same regex also matches
the local checkout's `discv5/src/...` paths; each matches exactly one file:

```sh
$ find build/src/discv5 -type f | grep -E 'discv5(-[0-9a-f]+/[0-9a-f]+)?/src/packet/mod\.rs$'
build/src/discv5/src/packet/mod.rs
$ find build/src/discv5 -type f | grep -E 'discv5(-[0-9a-f]+/[0-9a-f]+)?/src/subnet\.rs$'
build/src/discv5/src/subnet.rs
```

## T9. Write it down

### packet_kind_decode
Kind:     A (round-trip)
Calls:    packet::PacketKind::decode, packet::PacketKind::encode, packet::PacketKind::is_whoareyou (plus the `From<&PacketKind> for u8` and `Display for PacketKind` readers)
Oracle:   Parse input as `kind = input[0] % 3`, `auth = &input[1..]`; `Err` from `PacketKind::decode(kind, auth)` returns; otherwise `v.encode()` must not panic, `let k: u8 = (&v).into()`, `PacketKind::decode(k, &v.encode())` must succeed and equal `v` (`PartialEq`), `v.is_whoareyou() == (kind == 1)`, and formatting `v` must not panic. Any failure is a bug.
Compare:  Decoded `PacketKind` values, not bytes (handshake decode ignores trailing bytes after the optional ENR and Enr encoding may not round-trip byte-for-byte); compare all fields (`src_id`, `id_nonce`, `enr_seq`, `id_nonce_sig`, `ephem_pubkey`, `enr_record`); no fields ignored, no floats/slices/maps.
Contract: `PacketKind::decode(kind: u8, auth_data: &[u8])`: kind ∈ {0,1,2} and exact authdata sizes (0: 32 bytes; 1: 24 bytes; 2: ≥34 bytes with u8 sig/key sizes) per code, unknown kind → `Err(UnknownPacket)` (documented); arbitrary authdata bytes have no caller precondition; kind-2 trailing bytes after an optional ENR are ignored (inferred); `encode` is infallible and only receives decoded values whose lengths fit u8 (inferred).
Score:    reachability 3 + complexity 2 + oracle 3 = 8
Files:    `discv5(-[0-9a-f]+/[0-9a-f]+)?/src/packet/mod\.rs$`
Seeds:    authdata literals and reference packets in `src/packet/mod.rs` tests: WhoAreYou id_nonce `0102030405060708090a0b0c0d0e0f10` + enr_seq 0; Handshake src_id `[3;32]` + id_nonce_sig `[5;64]` + ephem_pubkey `[6;33]`; Handshake with the ENR RLP from `packet_encode_handshake_enr`/`packet_decode_ref_ping_handshake_enr`; src_id/node id from `packet_decode_ref_ping`; plus kind bytes 0/1/2 with truncated/oversized authdata.

### ip_subnet_parse
Kind:     A (round-trip)
Calls:    subnet::IpSubnet::from_str (FromStr), IpSubnet::to_string (Display), IpSubnet::network, IpSubnet::prefix_len, IpSubnet::contains, IpSubnet::source, IpSubnet::new, IpSubnet::host, SubnetMap::insert, SubnetMap::lookup, SubnetSet::insert, SubnetSet::contains
Oracle:   Map each input byte to 7-bit ASCII, split at first `\n` into `cidr` and optional `ip_text`; `Err` from `IpSubnet::from_str(cidr)` returns; otherwise `v.to_string()` must re-parse to `v`, `IpSubnet::new(v.network(), v.prefix_len()) == Ok(v)` with valid prefix bounds and `v.contains(&v.network())`; if `ip_text` parses as `IpAddr`, `v.contains(&ip) == (IpSubnet::new(ip, v.prefix_len()) == Ok(v))`, `IpSubnet::host(ip)` is the /32-or-/128 subnet and contains `ip`, `IpSubnet::source(ip, p)` contains `ip` and has documented prefix length, and a fresh `SubnetMap` lookup returns the most specific inserted subnet; any panic/failed expect/assertion is a bug.
Compare:  Decoded `IpSubnet` values with `Eq`, never input bytes or Display strings; input is non-canonical (host bits zeroed, bare address = host prefix, IPv6 spellings, prefix leading zeros); both network and prefix length compared, no fields ignored; `SubnetMap::iter` order is not compared (HashMap per prefix), only exact/single-key lookup/contains.
Contract: `IpSubnet::from_str` accepts `ip` or `ip/prefix` with IPv4 prefix 0..=32, IPv6 prefix 0..=128, canonicalizes host bits, bare ip becomes /32 or /128, invalid returns `Err` (documented); `IpSubnet::new` rejects too-long prefixes and zeroes host bits (documented); `host` full-prefix subnet (documented); `contains` membership (documented); `source(ip, ipv6_prefix_len)` treats IPv4/loopback/link-local/unique-local/NAT64 as host and clamps IPv6 prefix to ≤128 (documented); `SubnetMap::lookup` returns most specific containing subnet, `insert`/`remove` exact subnet, `iter` unordered (documented).
Score:    reachability 1 + complexity 2 + oracle 3 = 6
Files:    `discv5(-[0-9a-f]+/[0-9a-f]+)?/src/subnet\.rs$`
Seeds:    CIDR/IP strings from `src/subnet.rs` tests (`192.0.2.77/24`, `192.0.2.0/24`, `192.0.2.1/32`, `2001:db8:1:2:3:4:5:6/64`, `2001:db8::/64`, `::1/128`, `2001:db8::1`, rejects `2001:db8::/x`, `not an ip`) and `2001:db8::/32` from `src/permit_ban.rs` tests, paired on a second line with IPs such as `192.0.2.1`, `192.0.2.77`, `2001:db8:1:2::1`, `127.0.0.1`, `ff02::1`.

## Step 3. Configuration

Language cell picked first: `libfuzzer` × `none` (Rust's first cell in
`docs/onboarding/matrix.md`). `project.yaml` declares exactly that engine and
sanitizer, the project's `main_repo`, and the same pinned commit as the intake.

```sh
$ cat projects/discv5/project.yaml
homepage: https://github.com/dknopik/discv5
main_repo: https://github.com/dknopik/discv5
language: rust
fuzzing_engines: [libfuzzer]
sanitizers: [none]
architectures: [x86_64]
# Keep the coverage report to the project and harness source: the registry,
# rustup toolchain sources and system paths are not copied into $OUT.
coverage_extra_args: "-ignore-filename-regex=(/rustc/|/rust/registry/|/rust/rustup/|/usr/).*"

$ grep -rn 'TO''DO' projects/discv5
# no output (exit 1)
```

`Dockerfile` builds `FROM gcr.io/oss-fuzz-base/base-builder` (one of the
images the service keeps ready) and installs Rust 1.95.0 and
nightly-2026-10-01 under `/rust` with `/rust/rustup` as `RUSTUP_HOME`, as the
Rust guide requires. It copies only `build.sh`, `harness/` and `seeds/`; it
does not copy the discv5 checkout. The harness Cargo workspace takes discv5 as
a pinned git dependency:

```sh
$ grep -n 'discv5 = ' projects/discv5/harness/crates/*/Cargo.toml
projects/discv5/harness/crates/packet_kind_decode/Cargo.toml:12:discv5 = { git = "https://github.com/dknopik/discv5", rev = "91d61d05e2141c043ef893de7eadc7123a46a6cb" }
projects/discv5/harness/crates/ip_subnet_parse/Cargo.toml:12:discv5 = { git = "https://github.com/dknopik/discv5", rev = "91d61d05e2141c043ef893de7eadc7123a46a6cb" }
```

A normal ffuzz build builds exactly that repository commit (from Cargo's git
checkout), and a build with `-source build/src/discv5` mounts the workspace
checkout and the Rust overlay patches the dependency to that checkout:

```sh
$ ffuzz build projects/discv5 -engine libfuzzer -sanitizer none -no-bake -source build/src/discv5 -mount-path /src/discv5 -out build/out/discv5-local
...
ffuzz-overlay: cargo: https://github.com/dknopik/discv5 is the checkout at /src/discv5 (1 packages)
   Compiling discv5 v0.12.0 (/src/discv5)
...
build id  discv5-libfuzzer-none-x86_64-feb9c3a7ea22
targets   2
```

The default checklist build compiled the pinned git dependency:

```sh
   Compiling discv5 v0.12.0 (https://github.com/dknopik/discv5?rev=91d61d05e2141c043ef893de7eadc7123a46a6cb#91d61d05)
```

### T5 question 6: caller requirements for each kept target

#### packet_kind_decode

- `kind: u8`: any byte is accepted; 0=Message, 1=WhoAreYou, 2=Handshake are
  the valid kinds, others return `Err(PacketError::UnknownPacket)` without
  panicking (documented by the enum/`From` impl and match arms; inferred as a
  caller precondition: none beyond not expecting unknown kinds to succeed).
- `auth_data: &[u8]`: arbitrary bytes are accepted; kind 0 requires exactly 32
  bytes, kind 1 exactly 24 bytes, kind 2 at least 34 bytes with byte 32 =
  `id_nonce_sig` length (`u8`) and byte 33 = `ephem_pubkey` length (`u8`);
  invalid lengths/ENR return `Err` (documented in the code comments and
  inferred from the length checks).
- Trailing bytes after the optional ENR in a kind-2 handshake are ignored by
  `Enr::decode`; the harness therefore compares decoded values, never original
  bytes (inferred from the code).
- `PacketKind::encode` is infallible, returns a `Vec<u8>`, and writes the two
  handshake lengths with `as u8`; values returned by `decode` always have
  lengths ≤ 255 because they came from `u8` bytes, so the harness encodes only
  decoded values and asserts those lengths first (inferred from `encode`).
- The caller owns the returned `PacketKind` and its `Vec`/`Option<Enr>` fields;
  no explicit free is required (documented Rust ownership).
- `From<&PacketKind> for u8`, `is_whoareyou()`, `PartialEq` and `Display` have
  no caller preconditions; `Display` must not panic (documented trait APIs;
  panic-freedom inferred).

The harness enforces these by clamping the kind byte to `% 3`, calling
`PacketKind::decode(kind, auth)` for every non-empty input (and `(0, &[])` for
an empty one), returning on `Err` (legitimate rejection), checking handshake
lengths ≤ 255 before encoding, then performing the oracle's encode→decode
round trip, kind/`is_whoareyou` agreement, and `Display` call.

#### ip_subnet_parse

- `IpSubnet::from_str(s: &str)` accepts either a bare IP address or
  `ip/prefix_len`; the IP is parsed by `std::net::IpAddr` and the prefix by a
  `u8`, then constrained to 0..=32 (IPv4) or 0..=128 (IPv6); invalid input
  returns `Err(&'static str)` and must not panic (documented in `FromStr` and
  `IpSubnet::new`; any `&str` is a valid caller input).
- Parsed subnets are canonical: host bits are zeroed, a bare address becomes
  `/32` or `/128`, and `Display` writes `network/prefix_len` which must
  re-parse to the same value (documented on the type, `FromStr`, and `Display`;
  round-trip inferred from `Display`).
- `IpSubnet::new(ip, prefix_len)` rejects prefixes longer than the address
  width and zeroes host bits (documented). `host(ip)` returns the `/32` or
  `/128` subnet (documented). `contains(&ip)` tests membership (documented).
- `IpSubnet::source(ip, ipv6_prefix_len)` treats IPv4 as a host subnet and IPv6
  loopback/link-local/unique-local/NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`) as
  a host subnet; otherwise it uses the requested prefix clamped to ≤128
  (documented). The caller may pass any `u8` prefix; the harness passes
  `prefix_len.min(128)` as the oracle specifies.
- `SubnetMap`/`SubnetSet` take `impl Into<IpSubnet>`; `lookup` returns the most
  specific containing subnet (documented), `insert` returns the previous exact
  value / false for an exact duplicate (documented), and `iter` has no order
  guarantee (documented; the harness never relies on iteration order).
- Ownership: `IpSubnet` is `Copy`, collections own their entries (documented
  Rust types); no explicit free is required.

The harness maps input bytes to 7-bit ASCII, splits at the first `\n`, calls
`IpSubnet::from_str` on the first part, returns on `Err`, then checks the
`Display` round trip, `network`/`prefix_len`/`new`/`contains` invariants, and,
when the second part parses as `IpAddr`, `contains`, `host`, `source`, the
fresh `SubnetMap` most-specific lookup and `SubnetSet` insert/contains
agreements. It also compiles a compatibility shim (`harness/compat.c`) that the
service's Ubuntu 24.04 base-builder needs: the prebuilt clang libFuzzer calls
the glibc 2.38 `__isoc23_*` entry points and Rust's prebuilt std carries weak
glibc 2.39 `pidfd_*` references; the shim forwards/stubs them so the target
needs only Debian 12 glibc ≤ 2.36. (Worked around because the allowed
base-builder image is now Ubuntu 24.04/glibc 2.39, while the guest is Debian
12/glibc 2.36.)

## Step 4. Harnesses

Layout: a Cargo workspace at `harness/` with one staticlib crate per target
(`crates/packet_kind_decode`, `crates/ip_subnet_parse`); `build.sh` loops over
both, links each staticlib with `$LIB_FUZZING_ENGINE`, and ships one
`<target>_seed_corpus.zip` per target. Both harnesses are deterministic: no
clock, threads, network or disk I/O; each defines a deterministic `getrandom`
and both link `-Wl,-u,getrandom` so std's `HashMap` hasher is stable; both
count inputs reaching the target's call
and print `reached N/M inputs (P%)` at exit when `FFUZZ_STATS=1`.

```sh
$ FFUZZ_STATS=1 build/out/discv5/packet_kind_decode projects/discv5/seeds/packet_kind_decode/01_message 2>&1 | tail -1
packet_kind_decode: reached 1/1 inputs (100.00%)
$ FFUZZ_STATS=1 build/out/discv5/ip_subnet_parse projects/discv5/seeds/ip_subnet_parse/01_ipv4_cidr 2>&1 | tail -1
ip_subnet_parse: reached 1/1 inputs (100.00%)
```

Build evidence:

```sh
$ ffuzz build projects/discv5 -engine libfuzzer -sanitizer none -no-bake
...
build id  discv5-libfuzzer-none-x86_64-3529a65877c1
targets   2

TARGET              DICT  OPTIONS  SEED CORPUS
ip_subnet_parse     -     -        yes
packet_kind_decode  -     -        yes
feature set  discv5-libfuzzer-none-x86_64-3529a65877c1 (2 of 2 targets)
```

## Step 5. Acceptance checks 1–7 (libfuzzer × none)

`OUT=build/out/discv5`, `C=build/check/discv5/<target>`.

### Check 1: Builds

```sh
$ ffuzz build projects/discv5 -engine libfuzzer -sanitizer none -no-bake
# exit 0; listed ip_subnet_parse and packet_kind_decode (build id discv5-libfuzzer-none-x86_64-3529a65877c1)

$ ldd build/out/discv5/packet_kind_decode
	linux-vdso.so.1 (0x00007ffcc09fa000)
	libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x00007fdb0d8f7000)
	libresolv.so.2 => /lib/x86_64-linux-gnu/libresolv.so.2 (0x00007fdb0d8e6000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007fdb0d704000)
	/lib64/ld-linux-x86-64.so.2 (0x00007fdb0e9fe000)
$ ldd build/out/discv5/ip_subnet_parse
	linux-vdso.so.1 (0x00007fff619e9000)
	libm.so.6 => /lib/x86_64-linux-gnu/libm.so.6 (0x00007f3567d16000)
	libresolv.so.2 => /lib/x86_64-linux-gnu/libresolv.so.2 (0x00007f3567d05000)
	libc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f3567b23000)
	/lib64/ld-linux-x86-64.so.2 (0x00007f3568e26000)
```

Both exit 0; only Debian 12 base libraries (libm, libresolv, libc, loader) are
listed. The binaries are byte-identical across the final rebuild
(`sha256` packet `3463dfb170baa3dce9c784078c270e502d626d34526980eebc1295b8f3347b3c`,
subnet `93aa0ce2a57b59c06ba5c6aee86330c44060ea4474a664115be8eeedcbc2c314`).

### Check 2: Runs one input

```sh
$ build/out/discv5/packet_kind_decode projects/discv5/seeds/packet_kind_decode/01_message
...
Executed projects/discv5/seeds/packet_kind_decode/01_message in 0 ms
# exit 0, no ERROR: line
$ build/out/discv5/ip_subnet_parse projects/discv5/seeds/ip_subnet_parse/01_ipv4_cidr
...
Executed projects/discv5/seeds/ip_subnet_parse/01_ipv4_cidr in 0 ms
# exit 0, no ERROR: line
```

All 4 packet seeds and all 10 subnet seeds exit 0 with no `ERROR:` line.

### Check 3: Coverage is real

```sh
$ build/out/discv5/packet_kind_decode -runs=0 <dir with 01_message>  # INITED cov: 53
$ build/out/discv5/packet_kind_decode -runs=0 <dir with 02_whoareyou> # INITED cov: 47
$ build/out/discv5/ip_subnet_parse -runs=0 <dir with 01_ipv4_cidr>   # INITED cov: 43
$ build/out/discv5/ip_subnet_parse -runs=0 <dir with 02_ipv6_cidr>   # INITED cov: 47
```

Coverage is above zero and differs between the two seeds for both targets.

### Check 4: Deterministic

```sh
$ for i in 1 2 3; do build/out/discv5/packet_kind_decode -runs=0 <dir with 01_message> 2>&1 | grep -o 'INITED cov: [0-9]*'; done
INITED cov: 53
INITED cov: 53
INITED cov: 53
$ for i in 1 2 3; do build/out/discv5/ip_subnet_parse -runs=0 <dir with 01_ipv4_cidr> 2>&1 | grep -o 'INITED cov: [0-9]*'; done
INITED cov: 43
INITED cov: 43
INITED cov: 43
```

Spread is 0 (0% of the highest) for both targets.

### Check 5: Fuzzes

```sh
$ build/out/discv5/packet_kind_decode -max_total_time=300 -artifact_prefix=build/check/discv5/packet_kind_decode/crashes/ build/check/discv5/packet_kind_decode/corpus
#5	INITED cov: 100 ft: 147 corp: 4/293b exec/s: 0 rss: 511Mb
#44772964	DONE   cov: 362 ft: 734 corp: 184/15215b lim: 4096 exec/s: 148747 rss: 511Mb
Done 44772964 runs in 301 second(s)
# corpus files 4 -> 196, crashes 0, exec/s 148747 (>= 10)
$ build/out/discv5/ip_subnet_parse -max_total_time=300 -artifact_prefix=build/check/discv5/ip_subnet_parse/crashes/ build/check/discv5/ip_subnet_parse/corpus
#11	INITED cov: 69 ft: 111 corp: 9/226b exec/s: 0 rss: 502Mb
#36028365	DONE   cov: 319 ft: 540 corp: 72/1142b lim: 4096 exec/s: 119695 rss: 502Mb
Done 36028365 runs in 301 second(s)
# corpus files 10 -> 92, crashes 0, exec/s 119695 (>= 10)
```

Corpus rerun three times after fuzzing:

```sh
$ for i in 1 2 3; do build/out/discv5/packet_kind_decode -runs=0 build/check/discv5/packet_kind_decode/corpus 2>&1 | grep -o 'INITED cov: [0-9]*'; done
INITED cov: 362
INITED cov: 362
INITED cov: 362
$ for i in 1 2 3; do build/out/discv5/ip_subnet_parse -runs=0 build/check/discv5/ip_subnet_parse/corpus 2>&1 | grep -o 'INITED cov: [0-9]*'; done
INITED cov: 305
INITED cov: 305
INITED cov: 305
```

Spread is 0 for both.

### Check 6: Every crash is explained

No files in either `build/check/discv5/<target>/crashes/` directory after the
300 s runs (`find .../crashes -type f | wc -l` = 0 for both). No crash to
classify, no finding.

### Check 7: The target is reached

```sh
$ mkdir -p build/check/discv5/cov-corpus/packet_kind_decode build/check/discv5/cov-corpus/ip_subnet_parse
$ cp build/check/discv5/packet_kind_decode/corpus/* build/check/discv5/cov-corpus/packet_kind_decode/
$ cp build/check/discv5/ip_subnet_parse/corpus/* build/check/discv5/cov-corpus/ip_subnet_parse/
$ ffuzz coverage projects/discv5 -corpus-dir build/check/discv5/cov-corpus
TARGET              LINES            FUNCTIONS  BRANCHES  INPUTS
(all targets)       5.6% (358/6341)  5.9%       0.0%      288
ip_subnet_parse     3.5% (219/6281)  4.3%       0.0%      92
packet_kind_decode  2.2% (139/6221)  1.6%       0.0%      196
...
$ jq -r '.data[0].files[] | select(.filename | test("discv5(-[0-9a-f]+/[0-9a-f]+)?/src/packet/mod\\.rs$")) | "\\(.summary.lines.covered)/\\(.summary.lines.count) \\(.filename)"' build/coverage/discv5/report_target/packet_kind_decode/linux/summary.json
99/313 /rust/git/checkouts/discv5-a559d8ff9a881fb4/91d61d0/src/packet/mod.rs
$ jq -r '.data[0].files[] | select(.filename | test("discv5(-[0-9a-f]+/[0-9a-f]+)?/src/subnet\\.rs$")) | "\\(.summary.lines.covered)/\\(.summary.lines.count) \\(.filename)"' build/coverage/discv5/report_target/ip_subnet_parse/linux/summary.json
107/164 /rust/git/checkouts/discv5-a559d8ff9a881fb4/91d61d0/src/subnet.rs
```

`packet/mod.rs` is 99/313 = 31.6% covered (≥ 30%) and `subnet.rs` is
107/164 = 65.2% covered (≥ 30%). Per-function blocks in the covreport all have
a first count above zero:

- `packet_kind_decode`: `PacketKind::decode` 214, `PacketKind::encode` 18,
  `PacketKind::is_whoareyou` 18, `From<&PacketKind> for u8` 18,
  `Display::fmt` 18.
- `ip_subnet_parse`: `IpSubnet::from_str` 161, `Display::fmt` (called by
  `IpSubnet::to_string`) 69, `IpSubnet::network` 69, `IpSubnet::prefix_len`
  88, `IpSubnet::contains` 145, `IpSubnet::source` 19, `IpSubnet::new` 527,
  `IpSubnet::host` 63, `SubnetMap::insert` 57 and 38, `SubnetMap::lookup` 19
  and 57, `SubnetSet::insert` 57, `SubnetSet::contains` 57.

Workaround recorded: the first coverage run failed generating the HTML report
because `/out/rust/registry/...` and `/out/rust/rustup/...` sources are not
copied to `$OUT`; adding `coverage_extra_args` with
`-ignore-filename-regex=(/rustc/|/rust/registry/|/rust/rustup/|/usr/).*` to
`project.yaml` (as `languages/rust.md` advises) fixed the report without
excluding any discv5 source.
