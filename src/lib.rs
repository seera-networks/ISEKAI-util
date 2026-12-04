pub mod acme;
pub mod dns;
pub mod pop;

/// The `p256` this crate's public API speaks in.
///
/// **Re-exported so a consumer cannot end up with two of them.** `pop`'s
/// signatures carry `p256::PublicKey`, but `verify_pop` — the function most
/// callers use — takes a `serde_json::Value`, so a crate that bumped this
/// dependency without bumping its own `p256` would build happily with both
/// majors in the graph, and with the older `crypto-bigint` (RUSTSEC-2026-0387)
/// still in it. Through this, the version is one thing.
pub use p256;
pub mod secure_fs;
