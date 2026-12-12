//! Proof-of-Possession (PoP) primitives for ISEKAI Link P2P Connect.
//!
//! These helpers let the MASQUE Proxy verify, *offline*, that a request was
//! signed by the Endpoint private key that a given Endpoint Token is bound to.
//! The Endpoint's public key is carried inside the Endpoint Token as an
//! RFC 7800 `cnf.jwk` confirmation key (decision D-2 in
//! `docs/p2p_connect_implementation_plan.md`), so no round-trip to the Identity
//! API is required.
//!
//! This module implements the crypto building blocks from the spec
//! (`docs/p2p_connect_spec.md`):
//!
//! * §4.2 — Endpoint ID = `SHA256(JWK Thumbprint)`
//! * §8.0 — the PoP canonical request string and its signature
//! * RFC 7638 — the JWK thumbprint itself
//!
//! Two kinds of Endpoint key are accepted ([`KeyAlg`]):
//!
//! * **`EC` / `P-256`** — ECDSA P-256 / SHA-256 (ES256);
//! * **`AKP` / `ML-DSA-65` or `ML-DSA-87`** (RFC 9964) — FIPS 204 *pure*
//!   ML-DSA with an empty context string, the same set ISEKAI-identity
//!   accepts. ML-DSA-44 is registered by RFC 9964 but is not accepted by
//!   Identity, so it is refused here too.
//!
//! **The key chooses the algorithm.** Nothing in a request says which
//! algorithm its signature uses, so there is nothing an attacker can name to
//! pick a weaker one. A caller that should not take every kind of key — a
//! relay's node key at enrolment, say — asks [`key_alg`] and keeps its own
//! allow-list.
//!
//! It performs **no** timestamp-skew or nonce-replay checking; those are
//! stateful concerns handled by the request middleware (implementation-plan
//! phase 1).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Prefix that all Endpoint IDs carry (spec §8.1).
pub const ENDPOINT_ID_PREFIX: &str = "ep:";

/// Errors produced while deriving identifiers from, or verifying signatures
/// against, an Endpoint JWK.
#[derive(Debug, thiserror::Error)]
pub enum PopError {
    /// The supplied JWK value was not a JSON object.
    #[error("JWK is not a JSON object")]
    JwkNotObject,
    /// A required JWK member (`kty`, and `crv`, `x`, `y` for `EC` or `alg`,
    /// `pub` for `AKP`) was absent or not a string.
    #[error("JWK is missing required member `{0}`")]
    JwkMissingField(&'static str),
    /// The key is neither an EC P-256 key nor an ML-DSA-65/87 AKP key, the
    /// types P2P Connect supports.
    #[error("unsupported key: expected an EC P-256 or an ML-DSA-65/87 AKP JWK")]
    UnsupportedKey,
    /// The JWK could not be parsed into a usable public key, or carries
    /// private key material.
    #[error("invalid JWK public key: {0}")]
    InvalidPublicKey(String),
    /// The signature was not valid base64url.
    #[error("PoP signature is not valid base64url")]
    SignatureEncoding,
    /// The signature bytes were neither a 64-byte fixed (P1363) nor a DER ECDSA
    /// signature, or not the exact length of the key's ML-DSA signature.
    #[error("PoP signature is malformed")]
    SignatureMalformed,
    /// The signature did not verify against the canonical string and key.
    #[error("PoP signature verification failed")]
    VerificationFailed,
}

/// Which kind of Endpoint key a JWK is, and so which algorithm its PoP
/// signatures are verified with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyAlg {
    /// `EC` / `P-256`: ECDSA P-256 / SHA-256.
    Es256,
    /// `AKP` / `ML-DSA-65`: FIPS 204 pure ML-DSA-65, empty context.
    MlDsa65,
    /// `AKP` / `ML-DSA-87`: FIPS 204 pure ML-DSA-87, empty context.
    MlDsa87,
}

impl KeyAlg {
    /// The decoded length of an `AKP` key's `pub` and of its signatures, which
    /// FIPS 204 fixes per parameter set. `None` for a key that is not ML-DSA.
    fn ml_dsa_lengths(self) -> Option<(usize, usize)> {
        match self {
            Self::Es256 => None,
            Self::MlDsa65 => Some((1952, 3309)),
            Self::MlDsa87 => Some((2592, 4627)),
        }
    }
}

/// Which kind of Endpoint key `jwk` is, having parsed it as strictly as
/// [`verify_pop`] would.
///
/// **For callers that keep an allow-list.** [`verify_pop`] takes every kind of
/// key in [`KeyAlg`]; a caller that should not — a relay's node key at
/// enrolment is EC-only — checks this first rather than having that decided
/// for it here. An `Ok` means the key is one [`verify_pop`] can use, not just
/// that its `kty` was recognised.
pub fn key_alg(jwk: &Value) -> Result<KeyAlg, PopError> {
    Ok(match parse_key(jwk)? {
        EndpointKey::P256(_) => KeyAlg::Es256,
        EndpointKey::MlDsa { alg, .. } => alg,
    })
}

/// A parsed Endpoint public key.
enum EndpointKey {
    P256(p256::PublicKey),
    MlDsa { alg: KeyAlg, public: Vec<u8> },
}

/// Parse any supported Endpoint JWK, choosing by its `kty`.
fn parse_key(jwk: &Value) -> Result<EndpointKey, PopError> {
    if !jwk.is_object() {
        return Err(PopError::JwkNotObject);
    }
    match jwk_str(jwk, "kty")? {
        "EC" => public_key_from_jwk(jwk).map(EndpointKey::P256),
        "AKP" => {
            let (alg, _, public) = akp_public(jwk)?;
            Ok(EndpointKey::MlDsa { alg, public })
        }
        _ => Err(PopError::UnsupportedKey),
    }
}

/// The parameter set, the `pub` member as written, and the decoded public key
/// of an `AKP` JWK (RFC 9964).
///
/// **Strict, because these JWKs are attacker-supplied.** `alg` must be one of
/// the two parameter sets Identity accepts; `pub` must be canonical
/// base64url — no padding, no trailing bits, so one key has one spelling and
/// one thumbprint — and exactly the length FIPS 204 gives the parameter set.
/// The caller has already checked `kty`.
fn akp_public(jwk: &Value) -> Result<(KeyAlg, &str, Vec<u8>), PopError> {
    refuse_private_members(jwk)?;
    let alg = match jwk_str(jwk, "alg")? {
        "ML-DSA-65" => KeyAlg::MlDsa65,
        "ML-DSA-87" => KeyAlg::MlDsa87,
        // ML-DSA-44 included: registered by RFC 9964, refused by Identity.
        _ => return Err(PopError::UnsupportedKey),
    };
    let (public_len, _) = alg.ml_dsa_lengths().expect("an AKP alg is ML-DSA");
    let pub_b64 = jwk_str(jwk, "pub")?;
    let public = URL_SAFE_NO_PAD
        .decode(pub_b64)
        .map_err(|_| PopError::InvalidPublicKey("`pub` is not base64url".into()))?;
    if public.len() != public_len {
        return Err(PopError::InvalidPublicKey(format!(
            "`pub` is not the {public_len} bytes an {alg:?} public key is"
        )));
    }
    Ok((alg, pub_b64, public))
}

/// Refuse a JWK that carries private key material — `d` for `EC`, `priv` for
/// `AKP` — rather than ignore it.
///
/// A private key arriving where a public one is expected means something
/// upstream is mishandling it, and quietly using its public half would hide
/// that. Both members are checked whatever the `kty`, since neither belongs in
/// a public key of any type.
fn refuse_private_members(jwk: &Value) -> Result<(), PopError> {
    for member in ["d", "priv"] {
        if jwk.get(member).is_some() {
            return Err(PopError::InvalidPublicKey(format!(
                "JWK carries private key material (`{member}`)"
            )));
        }
    }
    Ok(())
}

/// Compute the RFC 7638 JWK thumbprint (SHA-256) of an Endpoint public key.
///
/// Only the required members are included, serialized as a whitespace-free
/// JSON object with the members in lexicographic order, exactly as RFC 7638
/// §3.2 prescribes: `crv`, `kty`, `x`, `y` for an EC key, and `alg`, `kty`,
/// `pub` for an AKP key (RFC 9964 §6). **`alg` is hashed for AKP**, unlike
/// anything in the EC branch, so the thumbprint also pins *which* ML-DSA the
/// key is for.
pub fn jwk_thumbprint(jwk: &Value) -> Result<[u8; 32], PopError> {
    if !jwk.is_object() {
        return Err(PopError::JwkNotObject);
    }
    refuse_private_members(jwk)?;
    // Reject an unsupported key up front so it is never mistaken for a merely
    // malformed supported one.
    match jwk_str(jwk, "kty")? {
        "EC" => {}
        "AKP" => {
            let (alg, pub_b64, _) = akp_public(jwk)?;
            let alg = match alg {
                KeyAlg::MlDsa65 => "ML-DSA-65",
                KeyAlg::MlDsa87 => "ML-DSA-87",
                KeyAlg::Es256 => unreachable!("an AKP key is ML-DSA"),
            };
            // alg < kty < pub. `pub_b64` is canonical, as `akp_public` checked.
            let canonical = format!(
                "{{\"alg\":{},\"kty\":\"AKP\",\"pub\":{}}}",
                json_string(alg),
                json_string(pub_b64),
            );
            return Ok(Sha256::digest(canonical.as_bytes()).into());
        }
        _ => return Err(PopError::UnsupportedKey),
    }
    if jwk_str(jwk, "crv")? != "P-256" {
        return Err(PopError::UnsupportedKey);
    }
    let kty = "EC";
    let crv = "P-256";
    let x = jwk_str(jwk, "x")?;
    let y = jwk_str(jwk, "y")?;

    // RFC 7638 §3.2: required members only, lexicographic order (crv < kty < x
    // < y), no whitespace. `json_string` handles quoting/escaping of values.
    let canonical = format!(
        "{{\"crv\":{},\"kty\":{},\"x\":{},\"y\":{}}}",
        json_string(crv),
        json_string(kty),
        json_string(x),
        json_string(y),
    );
    Ok(Sha256::digest(canonical.as_bytes()).into())
}

/// Derive the canonical (untruncated) Endpoint ID from an Endpoint JWK.
///
/// Per spec §4.2, `Endpoint ID = SHA256(JWK Thumbprint)`, rendered as
/// `"ep:" + lowercase-hex`. Note the spec applies SHA-256 to the thumbprint
/// (which is itself a SHA-256 digest); this is implemented literally.
pub fn endpoint_id_from_jwk(jwk: &Value) -> Result<String, PopError> {
    let thumbprint = jwk_thumbprint(jwk)?;
    let digest = Sha256::digest(thumbprint);
    Ok(format!("{ENDPOINT_ID_PREFIX}{}", hex_encode(&digest)))
}

/// Check that a presented Endpoint ID identifies the given JWK.
///
/// The spec (§8.1) allows an Endpoint ID to be presented truncated to the
/// leading 6–64 lowercase hex characters of the canonical value. A presented
/// id matches when it is `"ep:"` followed by an even-length lowercase-hex
/// prefix (6–64 chars) of the canonical hex digest.
pub fn endpoint_id_matches(presented: &str, jwk: &Value) -> Result<bool, PopError> {
    let Some(hex) = presented.strip_prefix(ENDPOINT_ID_PREFIX) else {
        return Ok(false);
    };
    if !(6..=64).contains(&hex.len()) || hex.len() % 2 != 0 {
        return Ok(false);
    }
    if !hex
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Ok(false);
    }
    let full = endpoint_id_from_jwk(jwk)?;
    Ok(full[ENDPOINT_ID_PREFIX.len()..].starts_with(hex))
}

/// Build the PoP canonical request string (spec §8.0).
///
/// ```text
/// <HTTP-METHOD>\n
/// <path-with-query>\n
/// <X-Endpoint-Id>\n
/// <X-PoP-Timestamp>\n
/// <X-PoP-Nonce>\n
/// BASE64URL(SHA256(request-body))
/// ```
///
/// `body` is hashed even when empty (an absent body uses `SHA256("")`), and the
/// final line carries no trailing newline.
pub fn canonical_pop_string(
    method: &str,
    path_with_query: &str,
    endpoint_id: &str,
    timestamp: &str,
    nonce: &str,
    body: &[u8],
) -> String {
    let body_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(body));
    format!("{method}\n{path_with_query}\n{endpoint_id}\n{timestamp}\n{nonce}\n{body_hash}")
}

/// How long each coordinate of a P-256 point is, and how long the SEC1
/// uncompressed encoding of the point is with its `0x04` tag.
///
/// RFC 7518 §6.2.1.2 requires an EC JWK's `x` and `y` to be the full field
/// size, left-padded — which is what makes a fixed length the right check
/// rather than a convenience.
const COORDINATE_LEN: usize = 32;
const SEC1_UNCOMPRESSED_LEN: usize = 1 + 2 * COORDINATE_LEN;

/// The P-256 public key an EC JWK names.
///
/// **Here because `p256` 0.14 has no JWK support**: it went out of the
/// RustCrypto elliptic-curve stack in that generation, and this module already
/// reads the members a thumbprint is made of. Taking 0.14 is what moves
/// `crypto-bigint` off 0.5 (RUSTSEC-2026-0387), so the conversion had to live
/// somewhere; one copy, beside `jwk_thumbprint`, is the place where both
/// planes already look.
///
/// **What makes this safe is not the parsing.** `from_sec1_bytes` is what
/// refuses a pair of coordinates that is not a point on the curve. The parsing
/// above it refuses anything that is not an EC P-256 key with two full-length
/// coordinates — so a short `x` cannot be zero-extended into a *different*
/// point, which is the one way sloppy decoding here would change which key a
/// JWK names. Full-length also means *canonically* encoded: the engine is
/// base64url with no padding and no trailing bits, so one key has one `x`.
///
/// **Members other than `kty`, `crv`, `x` and `y` are ignored**, which 0.13's
/// `from_jwk_str` did not do — it refused the whole key. That is deliberate
/// here: a JWK from a JWKS carries `kid`, `use`, `alg`, and none of them
/// change which key this is or what its thumbprint ([`jwk_thumbprint`], and so
/// the Endpoint ID) comes out as. **Private key material is the exception**:
/// a `d` is refused rather than ignored (see [`verify_pop`]).
pub fn public_key_from_jwk(jwk: &Value) -> Result<p256::PublicKey, PopError> {
    if !jwk.is_object() {
        return Err(PopError::JwkNotObject);
    }
    refuse_private_members(jwk)?;
    if jwk_str(jwk, "kty")? != "EC" {
        return Err(PopError::UnsupportedKey);
    }
    if jwk_str(jwk, "crv")? != "P-256" {
        return Err(PopError::UnsupportedKey);
    }
    let x = coordinate(jwk_str(jwk, "x")?)?;
    let y = coordinate(jwk_str(jwk, "y")?)?;

    let mut sec1 = [0u8; SEC1_UNCOMPRESSED_LEN];
    sec1[0] = 0x04;
    sec1[1..=COORDINATE_LEN].copy_from_slice(&x);
    sec1[1 + COORDINATE_LEN..].copy_from_slice(&y);
    p256::PublicKey::from_sec1_bytes(&sec1).map_err(|e| PopError::InvalidPublicKey(e.to_string()))
}

/// The EC JWK for a P-256 public key: `kty`, `crv`, `x`, `y`, and nothing else.
///
/// The members a thumbprint is computed over are exactly these four
/// ([`jwk_thumbprint`]), so a key that goes out this way and comes back through
/// [`public_key_from_jwk`] keeps its Endpoint ID.
///
/// **The order they appear in is not part of the contract.** `serde_json`
/// orders an object's members by key unless something in the graph turns on
/// its `preserve_order` feature, which is not this crate's to decide. Identity
/// does not rest on it: [`jwk_thumbprint`] builds the RFC 7638 form itself,
/// and anything that needs stable *text* has to canonicalise the same way
/// rather than compare what this returns.
pub fn jwk_from_public_key(key: &p256::PublicKey) -> Value {
    // `to_uncompressed_point` rather than `to_sec1_point(false)`: it returns a
    // statically sized point, so the fixed offsets below rest on a type rather
    // than on a `debug_assert` that a release build throws away.
    use p256::elliptic_curve::sec1::ToSec1Point;

    let point = key.to_uncompressed_point();
    let bytes: &[u8; SEC1_UNCOMPRESSED_LEN] = point.as_ref();
    serde_json::json!({
        "kty": "EC",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(&bytes[1..=COORDINATE_LEN]),
        "y": URL_SAFE_NO_PAD.encode(&bytes[1 + COORDINATE_LEN..]),
    })
}

/// One coordinate of a JWK point: base64url, and exactly the field size.
fn coordinate(value: &str) -> Result<[u8; COORDINATE_LEN], PopError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| PopError::InvalidPublicKey("a coordinate is not base64url".into()))?;
    bytes.try_into().map_err(|_| {
        PopError::InvalidPublicKey(format!(
            "a coordinate is not {COORDINATE_LEN} bytes, which RFC 7518 requires"
        ))
    })
}

/// Verify a PoP signature over `canonical` using the Endpoint's `cnf` JWK.
///
/// The algorithm is the key's ([`KeyAlg`]), never the request's. The signature
/// is base64url without padding, and is:
///
/// * for an `EC` / `P-256` key, an ECDSA P-256 / SHA-256 signature (spec §8.0)
///   in either 64-byte fixed (IEEE P1363 `r || s`, as produced by WebCrypto
///   and JWS ES256) or ASN.1 DER form;
/// * for an `AKP` / `ML-DSA-65` or `ML-DSA-87` key, the raw FIPS 204 *pure*
///   ML-DSA signature with an empty context, of exactly the parameter set's
///   length.
///
/// A JWK carrying private key material (`d`, `priv`) is refused. Returns
/// `Ok(())` on success.
pub fn verify_pop(jwk: &Value, canonical: &str, signature_b64url: &str) -> Result<(), PopError> {
    let key = parse_key(jwk)?;
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64url)
        .map_err(|_| PopError::SignatureEncoding)?;
    match key {
        EndpointKey::P256(public_key) => verify_es256(public_key, canonical, &sig_bytes),
        EndpointKey::MlDsa { alg, public } => verify_ml_dsa(alg, &public, canonical, &sig_bytes),
    }
}

fn verify_ml_dsa(
    alg: KeyAlg,
    public: &[u8],
    canonical: &str,
    sig_bytes: &[u8],
) -> Result<(), PopError> {
    use aws_lc_rs::signature::{ML_DSA_65, ML_DSA_87, UnparsedPublicKey};

    let (_, signature_len) = alg.ml_dsa_lengths().expect("an ML-DSA key");
    if sig_bytes.len() != signature_len {
        return Err(PopError::SignatureMalformed);
    }
    let algorithm = match alg {
        KeyAlg::MlDsa65 => &ML_DSA_65,
        KeyAlg::MlDsa87 => &ML_DSA_87,
        KeyAlg::Es256 => unreachable!("an ML-DSA key"),
    };
    // `public` is the raw key at exactly its FIPS 204 length, which is what
    // keeps `UnparsedPublicKey` from taking it as a DER SPKI instead.
    UnparsedPublicKey::new(algorithm, public)
        .verify(canonical.as_bytes(), sig_bytes)
        .map_err(|_| PopError::VerificationFailed)
}

fn verify_es256(
    public_key: p256::PublicKey,
    canonical: &str,
    sig_bytes: &[u8],
) -> Result<(), PopError> {
    use p256::ecdsa::signature::Verifier;

    let verifying_key = p256::ecdsa::VerifyingKey::from(public_key);
    let signature = p256::ecdsa::Signature::from_slice(sig_bytes)
        .or_else(|_| p256::ecdsa::Signature::from_der(sig_bytes))
        .map_err(|_| PopError::SignatureMalformed)?;

    verifying_key
        .verify(canonical.as_bytes(), &signature)
        .map_err(|_| PopError::VerificationFailed)
}

fn jwk_str<'a>(jwk: &'a Value, key: &'static str) -> Result<&'a str, PopError> {
    jwk.get(key)
        .and_then(Value::as_str)
        .ok_or(PopError::JwkMissingField(key))
}

/// Serialize a string as a JSON string literal (quoted and escaped).
fn json_string(s: &str) -> String {
    serde_json::to_string(s).expect("serializing a &str to JSON is infallible")
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from_digit((b >> 4) as u32, 16).expect("nibble is < 16"));
        out.push(char::from_digit((b & 0x0f) as u32, 16).expect("nibble is < 16"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;

    /// Build a deterministic signing key and its `cnf`-shaped public JWK.
    fn test_key() -> (p256::ecdsa::SigningKey, Value) {
        // Fixed non-zero scalar → deterministic (RFC 6979) signatures, so the
        // whole test is reproducible without an RNG.
        let signing_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let public_key = p256::PublicKey::from(*signing_key.verifying_key());
        let jwk = jwk_from_public_key(&public_key);
        (signing_key, jwk)
    }

    /// A key that goes out as a JWK and comes back is the same key — which is
    /// what the Endpoint ID resting on those four members requires.
    #[test]
    fn a_key_survives_the_jwk_round_trip() {
        let (signing_key, jwk) = test_key();
        let expected = p256::PublicKey::from(*signing_key.verifying_key());
        assert_eq!(public_key_from_jwk(&jwk).unwrap(), expected);

        // And the members are the four a thumbprint is made of, with nothing
        // else in the object.
        let mut members: Vec<&str> = jwk
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        assert_eq!(members, ["crv", "kty", "x", "y"]);
    }

    /// **The parsing's job**, now that it is ours: refuse anything that is not
    /// an EC P-256 key with two full-length coordinates, so that no two
    /// different JWKs can name one key.
    #[test]
    fn what_is_not_a_p256_jwk_is_refused() {
        let (_, good) = test_key();
        let x = good["x"].as_str().unwrap().to_owned();
        let y = good["y"].as_str().unwrap().to_owned();

        let cases: Vec<(&str, Value)> = vec![
            ("not an object", Value::String("ec".into())),
            (
                "another key type",
                serde_json::json!({"kty": "RSA", "crv": "P-256", "x": x, "y": y}),
            ),
            (
                "another curve",
                serde_json::json!({"kty": "EC", "crv": "P-384", "x": x, "y": y}),
            ),
            (
                "no y",
                serde_json::json!({"kty": "EC", "crv": "P-256", "x": x}),
            ),
            (
                "a coordinate that is not base64url",
                serde_json::json!({"kty": "EC", "crv": "P-256", "x": "!!!", "y": y}),
            ),
            (
                // Dropping the leading byte of `x` is the mistake a decoder
                // that zero-extends would turn into a *different* point.
                "a short coordinate",
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(&URL_SAFE_NO_PAD.decode(&x).unwrap()[1..]),
                    "y": y,
                }),
            ),
            (
                // Two valid-looking coordinates that are not a point on the
                // curve: this is the one `from_sec1_bytes` catches, not the
                // parsing.
                "a pair that is not on the curve",
                serde_json::json!({"kty": "EC", "crv": "P-256", "x": y, "y": x}),
            ),
            (
                // **One key, one `x`.** Padding would be a second spelling of
                // the same 32 bytes, and the Endpoint ID is a hash of the
                // strings — so the engine's `RequireNone` is load-bearing, and
                // this is what says so. (Measured: with an engine indifferent
                // to padding, this case is accepted and this test fails. An
                // engine that *required* padding would be caught by every
                // other test here instead, since no real JWK would decode.)
                "a padded coordinate",
                serde_json::json!({"kty": "EC", "crv": "P-256", "x": format!("{x}="), "y": y}),
            ),
            (
                // The other spelling: 32 bytes need 43 base64url characters,
                // whose last one carries four bits beyond them. Flipping one
                // decodes to the same bytes unless the engine refuses trailing
                // bits, which is the second half of "one key, one `x`".
                // (Measured the same way: allow trailing bits and this case is
                // accepted.)
                "a coordinate with trailing bits set",
                serde_json::json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": with_trailing_bits(&x),
                    "y": y,
                }),
            ),
        ];
        for (what, jwk) in cases {
            assert!(
                public_key_from_jwk(&jwk).is_err(),
                "{what} was accepted as a P-256 key",
            );
        }
    }

    /// Re-spell the last base64url character so that the four bits past the
    /// 32nd byte differ while the bits inside it do not: the same key, with
    /// trailing bits set.
    fn with_trailing_bits(coordinate: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let (head, last) = coordinate.split_at(coordinate.len() - 1);
        let value = ALPHABET
            .iter()
            .position(|c| *c == last.as_bytes()[0])
            .expect("a base64url character");
        // Keep the two significant bits, flip one of the four spare ones.
        let respelled = (value & 0b11_0000) | ((value & 0b00_1111) ^ 0b00_0001);
        format!("{head}{}", ALPHABET[respelled] as char)
    }

    /// A JWK out of a JWKS carries more than the four required members, and
    /// none of them change which key it is — 0.13 refused such a key, this
    /// does not, and the difference is deliberate.
    #[test]
    fn members_beyond_the_required_four_are_ignored() {
        let (signing_key, jwk) = test_key();
        let decorated = serde_json::json!({
            "kty": "EC",
            "crv": "P-256",
            "x": jwk["x"],
            "y": jwk["y"],
            "kid": "k1",
            "use": "sig",
            "alg": "ES256",
        });
        assert_eq!(
            public_key_from_jwk(&decorated).unwrap(),
            p256::PublicKey::from(*signing_key.verifying_key()),
        );
        // And the identity it carries is the same, because the thumbprint is
        // computed over the four.
        assert_eq!(
            endpoint_id_from_jwk(&decorated).unwrap(),
            endpoint_id_from_jwk(&jwk).unwrap(),
        );
    }

    #[test]
    fn sha256_empty_body_matches_known_vector() {
        // The last line of the canonical string for an empty body is a fixed,
        // well-known value; this pins the base64url(SHA256("")) encoding.
        let canonical = canonical_pop_string("GET", "/", "ep:abc", "t", "n", b"");
        let last = canonical.rsplit('\n').next().unwrap();
        assert_eq!(last, "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");
    }

    #[test]
    fn canonical_string_has_six_lines_and_no_trailing_newline() {
        let s = canonical_pop_string(
            "POST",
            "/v1/peer/connect?x=1",
            "ep:f4d9c3",
            "2026-07-13T08:10:00Z",
            "4mQx",
            b"{}",
        );
        assert_eq!(s.lines().count(), 6);
        assert!(!s.ends_with('\n'));
        assert!(s.starts_with("POST\n/v1/peer/connect?x=1\nep:f4d9c3\n"));
    }

    #[test]
    fn thumbprint_uses_rfc7638_canonical_ordering() {
        let (_sk, jwk) = test_key();
        let crv = jwk["crv"].as_str().unwrap();
        let kty = jwk["kty"].as_str().unwrap();
        let x = jwk["x"].as_str().unwrap();
        let y = jwk["y"].as_str().unwrap();
        // Independently constructed canonical form (members in lexicographic
        // order, no whitespace) must hash to the same digest.
        let expected_canonical = format!(r#"{{"crv":"{crv}","kty":"{kty}","x":"{x}","y":"{y}"}}"#);
        let expected: [u8; 32] = Sha256::digest(expected_canonical.as_bytes()).into();
        assert_eq!(jwk_thumbprint(&jwk).unwrap(), expected);
    }

    #[test]
    fn thumbprint_rejects_non_ec_key() {
        let rsa = serde_json::json!({ "kty": "RSA", "n": "aa", "e": "AQAB" });
        assert!(matches!(
            jwk_thumbprint(&rsa),
            Err(PopError::UnsupportedKey)
        ));
        let missing = serde_json::json!({ "kty": "EC", "crv": "P-256", "x": "aa" });
        assert!(matches!(
            jwk_thumbprint(&missing),
            Err(PopError::JwkMissingField("y"))
        ));
    }

    #[test]
    fn endpoint_id_is_stable_and_prefixed() {
        let (_sk, jwk) = test_key();
        let id = endpoint_id_from_jwk(&jwk).unwrap();
        assert!(id.starts_with("ep:"));
        assert_eq!(id.len(), ENDPOINT_ID_PREFIX.len() + 64); // hex of SHA-256
        assert_eq!(endpoint_id_from_jwk(&jwk).unwrap(), id); // deterministic
    }

    #[test]
    fn endpoint_id_matches_truncated_prefix() {
        let (_sk, jwk) = test_key();
        let full = endpoint_id_from_jwk(&jwk).unwrap();
        let hex = &full[ENDPOINT_ID_PREFIX.len()..];

        assert!(endpoint_id_matches(&full, &jwk).unwrap());
        assert!(endpoint_id_matches(&format!("ep:{}", &hex[..12]), &jwk).unwrap());
        // Too short (< 6 hex), wrong prefix, and uppercase are all rejected.
        assert!(!endpoint_id_matches("ep:ab", &jwk).unwrap());
        assert!(!endpoint_id_matches("ep:ffffffffffff", &jwk).unwrap());
        assert!(!endpoint_id_matches(&hex[..12], &jwk).unwrap()); // no "ep:"
    }

    #[test]
    fn verify_pop_accepts_valid_p1363_signature() {
        let (signing_key, jwk) = test_key();
        let endpoint_id = endpoint_id_from_jwk(&jwk).unwrap();
        let canonical = canonical_pop_string(
            "POST",
            "/v1/peer/connect",
            &endpoint_id,
            "2026-07-13T08:40:00Z",
            "nonce-abc",
            b"{\"capability\":\"cap_x\"}",
        );
        let signature: p256::ecdsa::Signature = signing_key.sign(canonical.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        assert!(verify_pop(&jwk, &canonical, &sig_b64).is_ok());
    }

    #[test]
    fn verify_pop_accepts_der_signature() {
        let (signing_key, jwk) = test_key();
        let canonical =
            canonical_pop_string("GET", "/v1/peer/connections/x", "ep:a", "t", "n", b"");
        let signature: p256::ecdsa::Signature = signing_key.sign(canonical.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes());

        assert!(verify_pop(&jwk, &canonical, &sig_b64).is_ok());
    }

    #[test]
    fn verify_pop_rejects_tampered_message_and_signature() {
        let (signing_key, jwk) = test_key();
        let canonical = canonical_pop_string("POST", "/v1/peer/connect", "ep:a", "t", "n", b"body");
        let signature: p256::ecdsa::Signature = signing_key.sign(canonical.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        // Tampered canonical string → verification fails.
        let tampered = canonical.replacen("POST", "GET", 1);
        assert!(matches!(
            verify_pop(&jwk, &tampered, &sig_b64),
            Err(PopError::VerificationFailed)
        ));

        // Flipped signature byte → still fails (as verification, not a parse
        // error, since the length stays valid).
        let mut raw = signature.to_bytes();
        raw[0] ^= 0x01;
        let bad_b64 = URL_SAFE_NO_PAD.encode(raw);
        assert!(verify_pop(&jwk, &canonical, &bad_b64).is_err());

        // Non-base64url signature.
        assert!(matches!(
            verify_pop(&jwk, &canonical, "not*base64*"),
            Err(PopError::SignatureEncoding)
        ));
    }

    /// **The EC identity does not move.** Pinned from the code before ML-DSA
    /// support went in, so any change to the EC branch that alters a
    /// thumbprint or Endpoint ID shows up here rather than as every existing
    /// Endpoint failing to match its token.
    #[test]
    fn the_ec_thumbprint_and_endpoint_id_are_pinned() {
        let (_, jwk) = test_key();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(jwk_thumbprint(&jwk).unwrap()),
            "gWjt7nmB1udyFpLYVp0SxJnI8lJEvl7q8AFYZRqnGV8",
        );
        assert_eq!(
            endpoint_id_from_jwk(&jwk).unwrap(),
            "ep:4c7c180f53e718e1aab4acb2e8e7fab90521c4b51807a412d4a55a67971cd38b",
        );
        assert_eq!(key_alg(&jwk).unwrap(), KeyAlg::Es256);
    }

    /// An AKP JWK whose `pub` is Identity's fixed test pattern,
    /// `(i % 251) + 1` over the parameter set's public-key length.
    fn patterned_akp_jwk(alg: &str, len: usize) -> Value {
        let public: Vec<u8> = (0..len).map(|i| (i % 251) as u8 + 1).collect();
        serde_json::json!({"kty": "AKP", "alg": alg, "pub": URL_SAFE_NO_PAD.encode(public)})
    }

    /// **Against Identity's independently computed vectors** (ISEKAI-identity
    /// `src/domain/jwk.rs`,
    /// `the_akp_thumbprint_matches_an_independently_computed_vector`), so the
    /// two sides agree on which Endpoint an ML-DSA key is.
    #[test]
    fn the_akp_thumbprint_matches_identitys_vectors() {
        for (alg, len, thumbprint, endpoint_id) in [
            (
                "ML-DSA-65",
                1952,
                "3kiL4VBXaneRXC9ecEej6Z9UQbHAFaARk1x7NVUqhTA",
                "ep:b451dd8b4fd5f392b849fd9ecea6e5564f69d2913f784ef0140822b90a2e1890",
            ),
            (
                "ML-DSA-87",
                2592,
                "LYP9ppXzTkhGp1CTTxzBeFVm25vBtaWiuwSIPgH_Y48",
                "ep:2fbea87e321aacc1716aadecaf9cbc6c1a21f4e9e42556eb436b22f6cf69a26c",
            ),
        ] {
            let jwk = patterned_akp_jwk(alg, len);
            assert_eq!(
                URL_SAFE_NO_PAD.encode(jwk_thumbprint(&jwk).unwrap()),
                thumbprint,
                "{alg} thumbprint",
            );
            assert_eq!(endpoint_id_from_jwk(&jwk).unwrap(), endpoint_id, "{alg}");
            assert!(endpoint_id_matches(&endpoint_id[..15], &jwk).unwrap());
        }
    }

    /// RFC 9964 §6: `alg`, `kty`, `pub`, in that order — **`alg` is part of
    /// the hash**, so the thumbprint pins the parameter set as well as the key.
    #[test]
    fn the_akp_thumbprint_uses_rfc7638_canonical_ordering() {
        let jwk = patterned_akp_jwk("ML-DSA-65", 1952);
        let mut members: Vec<&str> = jwk
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        members.sort_unstable();
        let expected_canonical = format!(
            r#"{{"alg":"ML-DSA-65","kty":"AKP","pub":"{}"}}"#,
            jwk["pub"].as_str().unwrap()
        );
        let expected: [u8; 32] = Sha256::digest(expected_canonical.as_bytes()).into();
        assert_eq!(jwk_thumbprint(&jwk).unwrap(), expected);
        assert_eq!(members, ["alg", "kty", "pub"]);
    }

    /// A freshly generated ML-DSA key and its `cnf`-shaped JWK.
    fn ml_dsa_key(alg: KeyAlg) -> (aws_lc_rs::signature::PqdsaKeyPair, Value) {
        use aws_lc_rs::signature::{KeyPair, ML_DSA_65_SIGNING, ML_DSA_87_SIGNING, PqdsaKeyPair};

        let (signing, name) = match alg {
            KeyAlg::MlDsa65 => (&ML_DSA_65_SIGNING, "ML-DSA-65"),
            KeyAlg::MlDsa87 => (&ML_DSA_87_SIGNING, "ML-DSA-87"),
            KeyAlg::Es256 => unreachable!(),
        };
        let key_pair = PqdsaKeyPair::generate(signing).unwrap();
        let jwk = serde_json::json!({
            "kty": "AKP",
            "alg": name,
            "pub": URL_SAFE_NO_PAD.encode(key_pair.public_key().as_ref()),
        });
        (key_pair, jwk)
    }

    fn ml_dsa_sign(key_pair: &aws_lc_rs::signature::PqdsaKeyPair, message: &str) -> Vec<u8> {
        let mut signature = vec![0; key_pair.algorithm().signature_len()];
        let len = key_pair.sign(message.as_bytes(), &mut signature).unwrap();
        signature.truncate(len);
        signature
    }

    #[test]
    fn verify_pop_round_trips_ml_dsa_and_refuses_tampering() {
        for alg in [KeyAlg::MlDsa65, KeyAlg::MlDsa87] {
            let (key_pair, jwk) = ml_dsa_key(alg);
            assert_eq!(key_alg(&jwk).unwrap(), alg);

            let endpoint_id = endpoint_id_from_jwk(&jwk).unwrap();
            let canonical = canonical_pop_string(
                "POST",
                "/v1/peer/connect",
                &endpoint_id,
                "2026-12-12T08:40:00Z",
                "nonce-abc",
                b"{\"capability\":\"cap_x\"}",
            );
            let signature = ml_dsa_sign(&key_pair, &canonical);
            let (_, signature_len) = alg.ml_dsa_lengths().unwrap();
            assert_eq!(signature.len(), signature_len, "{alg:?}");
            let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);

            verify_pop(&jwk, &canonical, &sig_b64).unwrap();

            let tampered = canonical.replacen("POST", "GET", 1);
            assert!(
                matches!(
                    verify_pop(&jwk, &tampered, &sig_b64),
                    Err(PopError::VerificationFailed)
                ),
                "{alg:?}: a tampered message was accepted",
            );

            let mut flipped = signature.clone();
            flipped[0] ^= 0x01;
            assert!(
                matches!(
                    verify_pop(&jwk, &canonical, &URL_SAFE_NO_PAD.encode(&flipped)),
                    Err(PopError::VerificationFailed)
                ),
                "{alg:?}: a tampered signature was accepted",
            );

            // A signature that is valid, but by another key of the same kind.
            let (_, other_jwk) = ml_dsa_key(alg);
            assert!(matches!(
                verify_pop(&other_jwk, &canonical, &sig_b64),
                Err(PopError::VerificationFailed)
            ));
        }
    }

    /// **The key chooses the algorithm.** An ML-DSA-65 signature presented
    /// under the same `pub` relabelled as ML-DSA-87 — or the other way round —
    /// does not get through, because the lengths do not fit the other set.
    #[test]
    fn a_relabelled_parameter_set_is_refused() {
        let (key_pair, jwk) = ml_dsa_key(KeyAlg::MlDsa65);
        let canonical = canonical_pop_string("GET", "/", "ep:a", "t", "n", b"");
        let sig_b64 = URL_SAFE_NO_PAD.encode(ml_dsa_sign(&key_pair, &canonical));
        let mut relabelled = jwk.clone();
        relabelled["alg"] = "ML-DSA-87".into();
        assert!(matches!(
            verify_pop(&relabelled, &canonical, &sig_b64),
            Err(PopError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn what_is_not_an_accepted_akp_key_is_refused() {
        let good = patterned_akp_jwk("ML-DSA-65", 1952);
        let pub_b64 = good["pub"].as_str().unwrap().to_owned();
        let short = URL_SAFE_NO_PAD.encode(&URL_SAFE_NO_PAD.decode(&pub_b64).unwrap()[1..]);
        // 1952 is not a multiple of 3, so the canonical spelling ends in
        // spare bits and a padded one exists.
        assert_ne!(1952 % 3, 0);

        type IsExpected = fn(&PopError) -> bool;
        let cases: Vec<(&str, Value, IsExpected)> = vec![
            (
                // Registered by RFC 9964, not accepted by Identity.
                "ML-DSA-44",
                patterned_akp_jwk("ML-DSA-44", 1312),
                |e| matches!(e, PopError::UnsupportedKey),
            ),
            (
                "an EC alg on an AKP key",
                serde_json::json!({"kty": "AKP", "alg": "ES256", "pub": pub_b64}),
                |e| matches!(e, PopError::UnsupportedKey),
            ),
            (
                "no alg",
                serde_json::json!({"kty": "AKP", "pub": pub_b64}),
                |e| matches!(e, PopError::JwkMissingField("alg")),
            ),
            (
                "no pub",
                serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65"}),
                |e| matches!(e, PopError::JwkMissingField("pub")),
            ),
            (
                "a short pub",
                serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": short}),
                |e| matches!(e, PopError::InvalidPublicKey(_)),
            ),
            (
                // ML-DSA-87's length under ML-DSA-65's name.
                "a pub of the other parameter set's length",
                patterned_akp_jwk("ML-DSA-65", 2592),
                |e| matches!(e, PopError::InvalidPublicKey(_)),
            ),
            (
                "a padded pub",
                serde_json::json!({"kty": "AKP", "alg": "ML-DSA-65", "pub": format!("{pub_b64}=")}),
                |e| matches!(e, PopError::InvalidPublicKey(_)),
            ),
            (
                "a pub with trailing bits set",
                serde_json::json!({
                    "kty": "AKP",
                    "alg": "ML-DSA-65",
                    "pub": with_trailing_bits(&pub_b64),
                }),
                |e| matches!(e, PopError::InvalidPublicKey(_)),
            ),
            (
                "a priv member",
                serde_json::json!({
                    "kty": "AKP",
                    "alg": "ML-DSA-65",
                    "pub": pub_b64,
                    "priv": "AAAA",
                }),
                |e| matches!(e, PopError::InvalidPublicKey(_)),
            ),
        ];
        let canonical = canonical_pop_string("GET", "/", "ep:a", "t", "n", b"");
        let signature = URL_SAFE_NO_PAD.encode(vec![0u8; 3309]);
        for (what, jwk, expected) in cases {
            // Every entry point refuses it, the same way.
            for (entry, result) in [
                ("jwk_thumbprint", jwk_thumbprint(&jwk).map(|_| ())),
                ("key_alg", key_alg(&jwk).map(|_| ())),
                ("verify_pop", verify_pop(&jwk, &canonical, &signature)),
            ] {
                match result {
                    Err(e) if expected(&e) => {}
                    other => panic!("{what}: {entry} gave {other:?}"),
                }
            }
        }
    }

    #[test]
    fn a_malformed_ml_dsa_signature_is_refused() {
        let (key_pair, jwk) = ml_dsa_key(KeyAlg::MlDsa65);
        let canonical = canonical_pop_string("GET", "/", "ep:a", "t", "n", b"");
        let signature = ml_dsa_sign(&key_pair, &canonical);
        let sig_b64 = URL_SAFE_NO_PAD.encode(&signature);

        // One byte short, and one byte long.
        for wrong in [
            &signature[..3308],
            &[signature.as_slice(), &[0]].concat()[..],
        ] {
            assert!(matches!(
                verify_pop(&jwk, &canonical, &URL_SAFE_NO_PAD.encode(wrong)),
                Err(PopError::SignatureMalformed)
            ));
        }
        // 3309 bytes leave spare bits, so a padded spelling exists; it is
        // refused as encoding rather than decoded to the same signature.
        assert!(matches!(
            verify_pop(&jwk, &canonical, &format!("{sig_b64}=")),
            Err(PopError::SignatureEncoding)
        ));
    }

    /// `d` is refused on an EC key too: the check is for every caller, not
    /// only the AKP path.
    #[test]
    fn an_ec_jwk_with_a_private_scalar_is_refused() {
        let (signing_key, jwk) = test_key();
        let mut private = jwk.clone();
        private["d"] = URL_SAFE_NO_PAD.encode(signing_key.to_bytes()).into();
        let canonical = canonical_pop_string("GET", "/", "ep:a", "t", "n", b"");
        let signature: p256::ecdsa::Signature = signing_key.sign(canonical.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());

        assert!(matches!(
            public_key_from_jwk(&private),
            Err(PopError::InvalidPublicKey(_))
        ));
        assert!(matches!(
            jwk_thumbprint(&private),
            Err(PopError::InvalidPublicKey(_))
        ));
        assert!(matches!(
            verify_pop(&private, &canonical, &sig_b64),
            Err(PopError::InvalidPublicKey(_))
        ));
        verify_pop(&jwk, &canonical, &sig_b64).unwrap();
    }
}
