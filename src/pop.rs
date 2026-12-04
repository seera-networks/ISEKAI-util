//! Proof-of-Possession (PoP) primitives for ISEKAI Link P2P Connect.
//!
//! These helpers let the MASQUE Proxy verify, *offline*, that a request was
//! signed by the Endpoint private key that a given Endpoint Token is bound to.
//! The Endpoint's ECDSA P-256 public key is carried inside the Endpoint Token
//! as an RFC 7800 `cnf.jwk` confirmation key (decision D-2 in
//! `docs/p2p_connect_implementation_plan.md`), so no round-trip to the Identity
//! API is required.
//!
//! This module implements the crypto building blocks from the spec
//! (`docs/p2p_connect_spec.md`):
//!
//! * §4.2 — Endpoint ID = `SHA256(JWK Thumbprint)`
//! * §8.0 — the PoP canonical request string and its ECDSA P-256 / SHA-256
//!   signature
//! * RFC 7638 — the JWK thumbprint itself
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
    /// A required JWK member (`kty`, `crv`, `x`, `y`) was absent or not a string.
    #[error("JWK is missing required member `{0}`")]
    JwkMissingField(&'static str),
    /// The key is not an EC P-256 key, the only type P2P Connect supports.
    #[error("unsupported key: expected an EC P-256 JWK")]
    UnsupportedKey,
    /// The JWK could not be parsed into a usable public key.
    #[error("invalid JWK public key: {0}")]
    InvalidPublicKey(String),
    /// The signature was not valid base64url.
    #[error("PoP signature is not valid base64url")]
    SignatureEncoding,
    /// The signature bytes were neither a 64-byte fixed (P1363) nor a DER ECDSA
    /// signature.
    #[error("PoP signature is malformed")]
    SignatureMalformed,
    /// The signature did not verify against the canonical string and key.
    #[error("PoP signature verification failed")]
    VerificationFailed,
}

/// Compute the RFC 7638 JWK thumbprint (SHA-256) of an EC P-256 public key.
///
/// Only the required members for an EC key — `crv`, `kty`, `x`, `y` — are
/// included, serialized as a whitespace-free JSON object with the members in
/// lexicographic order, exactly as RFC 7638 §3.2 prescribes.
pub fn jwk_thumbprint(jwk: &Value) -> Result<[u8; 32], PopError> {
    if !jwk.is_object() {
        return Err(PopError::JwkNotObject);
    }
    // Reject a non-EC/P-256 key up front so an unsupported key type is never
    // mistaken for a merely malformed EC key.
    if jwk_str(jwk, "kty")? != "EC" {
        return Err(PopError::UnsupportedKey);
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
/// the Endpoint ID) comes out as.
pub fn public_key_from_jwk(jwk: &Value) -> Result<p256::PublicKey, PopError> {
    if !jwk.is_object() {
        return Err(PopError::JwkNotObject);
    }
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
/// The signature must be an ECDSA P-256 / SHA-256 signature (spec §8.0),
/// base64url-encoded, in either 64-byte fixed (IEEE P1363 `r || s`, as produced
/// by WebCrypto and JWS ES256) or ASN.1 DER form. Returns `Ok(())` on success.
pub fn verify_pop(jwk: &Value, canonical: &str, signature_b64url: &str) -> Result<(), PopError> {
    use p256::ecdsa::signature::Verifier;

    let public_key = public_key_from_jwk(jwk)?;
    let verifying_key = p256::ecdsa::VerifyingKey::from(public_key);

    let sig_bytes = URL_SAFE_NO_PAD
        .decode(signature_b64url)
        .map_err(|_| PopError::SignatureEncoding)?;
    let signature = p256::ecdsa::Signature::from_slice(&sig_bytes)
        .or_else(|_| p256::ecdsa::Signature::from_der(&sig_bytes))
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
}
