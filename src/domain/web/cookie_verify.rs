use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use std::io::Read;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretMatch {
    pub scheme: &'static str,
    pub secret: String,
}

pub const CANDIDATE_SECRETS: &[&str] = &[
    "secret",
    "changeme",
    "change-me",
    "super-secret-key",
    "supersecret",
    "your-secret-key",
    "your-256-bit-secret",
    "jwt-secret",
    "app-secret",
    "app_key",
    "s3cr3t",
    "test",
    "dev",
    "development",
    "secret-key",
    "secretkey",
    "password",
    "keyboard cat",
    "django-insecure",
    "flask-secret",
    "my-secret",
    "mysecret",
    "",
];

pub fn verify_cookie_value(value: &str) -> Option<SecretMatch> {
    verify_jwt(value)
        .or_else(|| verify_express_signed(value))
        .or_else(|| verify_flask_signed(value))
        .or_else(|| verify_django_signed(value))
}

/// Django salts that ship with the framework. The session cookie is signed with
/// the project SECRET_KEY plus one of these salts.
const DJANGO_SALTS: &[&str] = &[
    "",
    "django.core.signing.Signer",
    "django.contrib.sessions",
    "django.contrib.sessions.backends.signed_cookies",
    "django.contrib.messages",
    "django.contrib.messages.storage.cookie.CookieStorage",
    "django.contrib.auth",
];

/// Hard ceiling on a decoded Django session payload (1 MiB). A cookie header is
/// attacker-controlled and not bounded by the response body cap.
const MAX_SESSION_BYTES: u64 = 1 << 20;

pub fn decode_django_session(value: &str) -> Option<serde_json::Value> {
    let (signed, signature) = value.rsplit_once(':')?;
    if signature.is_empty() {
        return None;
    }
    let (data, timestamp) = signed.rsplit_once(':')?;
    if timestamp.is_empty() || !timestamp.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    let outer = general_purpose::STANDARD
        .decode(data)
        .or_else(|_| general_purpose::URL_SAFE.decode(data))
        .ok()?;
    let json_bytes = if outer.first() == Some(&b'.') {
        let inner = general_purpose::STANDARD
            .decode(&outer[1..])
            .or_else(|_| general_purpose::URL_SAFE.decode(&outer[1..]))
            .ok()?;
        // Cap the inflate: a Set-Cookie header is not bounded by `max_body`, so a
        // hand-crafted zlib bomb must not balloon into memory here.
        let mut inflated = Vec::new();
        flate2::read::ZlibDecoder::new(inner.as_slice())
            .take(MAX_SESSION_BYTES)
            .read_to_end(&mut inflated)
            .ok()?;
        if inflated.len() as u64 >= MAX_SESSION_BYTES {
            return None;
        }
        inflated
    } else {
        outer
    };

    serde_json::from_slice(&json_bytes).ok()
}

pub fn verify_jwt(token: &str) -> Option<SecretMatch> {
    let mut parts = token.split('.');
    let header_b64 = parts.next()?;
    let payload_b64 = parts.next()?;
    let signature_b64 = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if header_b64.is_empty() || payload_b64.is_empty() {
        return None;
    }

    let header = b64url_decode(header_b64)?;
    let header: serde_json::Value = serde_json::from_slice(&header).ok()?;
    let algorithm = header.get("alg")?.as_str()?;
    let signature = b64url_decode(signature_b64)?;
    let signing_input = format!("{}.{}", header_b64, payload_b64);

    let (scheme, matched) = match algorithm {
        "HS256" => (
            "jwt-hs256",
            find_secret(&signature, |secret| {
                hmac_sha256(secret.as_bytes(), signing_input.as_bytes()).to_vec()
            }),
        ),
        "HS512" => (
            "jwt-hs512",
            find_secret(&signature, |secret| {
                hmac_sha512(secret.as_bytes(), signing_input.as_bytes()).to_vec()
            }),
        ),
        _ => return None,
    };

    matched.map(|secret| SecretMatch { scheme, secret })
}

pub fn verify_express_signed(value: &str) -> Option<SecretMatch> {
    let raw = value.strip_prefix("s:")?;
    let (payload, signature) = raw.rsplit_once('.')?;
    if payload.is_empty() || signature.is_empty() {
        return None;
    }

    let secret = find_secret(signature.as_bytes(), |secret| {
        general_purpose::STANDARD_NO_PAD
            .encode(hmac_sha256(secret.as_bytes(), payload.as_bytes()))
            .into_bytes()
    })?;
    Some(SecretMatch {
        scheme: "express",
        secret,
    })
}

fn find_secret<F>(expected: &[u8], compute: F) -> Option<String>
where
    F: Fn(&str) -> Vec<u8>,
{
    CANDIDATE_SECRETS.iter().find_map(|secret| {
        let candidate = compute(secret);
        constant_eq(&candidate, expected).then(|| (*secret).to_string())
    })
}

pub fn verify_flask_signed(value: &str) -> Option<SecretMatch> {
    let (signed, signature) = value.rsplit_once('.')?;
    if signed.is_empty() || signature.is_empty() {
        return None;
    }
    let signature = b64url_decode(signature)?;

    let secret = find_secret(&signature, |secret| {
        hmac_sha1(secret.as_bytes(), signed.as_bytes()).to_vec()
    })?;
    Some(SecretMatch {
        scheme: "flask",
        secret,
    })
}

pub fn verify_django_signed(value: &str) -> Option<SecretMatch> {
    let (signed, signature) = value.rsplit_once(':')?;
    if signed.is_empty() || signature.is_empty() {
        return None;
    }
    // The token before the signature is `<payload>:<timestamp>`; the middle
    // field must be a Unix timestamp or this is not a Django signature.
    let (_, timestamp) = signed.rsplit_once(':')?;
    if timestamp.is_empty() || !timestamp.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }

    let secret = CANDIDATE_SECRETS.iter().find_map(|secret| {
        let matched = DJANGO_SALTS.iter().any(|salt| {
            let message = format!("{}{}", salt, signed);
            let digest = hmac_sha256(secret.as_bytes(), message.as_bytes());
            let encoded = general_purpose::STANDARD_NO_PAD.encode(digest);
            constant_eq(encoded.as_bytes(), signature.as_bytes())
        });
        matched.then(|| (*secret).to_string())
    })?;
    Some(SecretMatch {
        scheme: "django",
        secret,
    })
}

fn constant_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |acc, (a, b)| acc | (a ^ b))
        == 0
}

fn b64url_decode(value: &str) -> Option<Vec<u8>> {
    general_purpose::URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| general_purpose::URL_SAFE.decode(value))
        .ok()
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn hmac_sha512(key: &[u8], message: &[u8]) -> [u8; 64] {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

fn hmac_sha1(key: &[u8], message: &[u8]) -> [u8; 20] {
    let mut mac = Hmac::<Sha1>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    const JWT: &str = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.8qZF8vbN3UpcanXFc-mPXJkOPN01-bRch8XX3rToP1U";
    const JWT512: &str = "eyJhbGciOiJIUzUxMiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.MlnjJP_zDC_TaIP5fy88D__hIsoZSf9DTMEgs6FHt1tCz17m5yBLdn00m6n74KdpkCpRhLmpJDoga8A7qHwqSA";
    const EXPRESS: &str = "s:abc123.L3URH8qEUlRhbJErOXuJ/R5i21GJUY02kERb2c2p5w0";
    const FLASK: &str = "eyJ1IjoxfQ.1700000000.4-PRUm4UlqZ-sm60M0IjLSfQCeU";
    const DJANGO: &str = r#"{"uid":1}:1700000000:CWdImikHvSUdTZScRer+dmEebH7hLskmYLTN09xlCMA"#;

    #[test]
    fn jwt_hs256_with_known_secret_is_detected() {
        let matched = verify_jwt(JWT).expect("match");
        assert_eq!(matched.scheme, "jwt-hs256");
        assert_eq!(matched.secret, "secret");
    }

    #[test]
    fn jwt_hs512_with_known_secret_is_detected() {
        let matched = verify_jwt(JWT512).expect("match");
        assert_eq!(matched.scheme, "jwt-hs512");
        assert_eq!(matched.secret, "changeme");
    }

    #[test]
    fn jwt_alg_none_and_garbage_are_ignored() {
        assert!(verify_jwt("eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.").is_none());
        assert!(verify_jwt("not-a-jwt").is_none());
        assert!(verify_jwt("a.b.c.d").is_none());
    }

    #[test]
    fn express_signature_with_default_secret_is_detected() {
        let matched = verify_express_signed(EXPRESS).expect("match");
        assert_eq!(matched.secret, "keyboard cat");
    }

    #[test]
    fn express_signature_with_unknown_secret_is_rejected() {
        assert!(verify_express_signed("s:abc123.bm90LWEtc2ln").is_none());
        assert!(verify_express_signed("abc123.sig").is_none());
    }

    #[test]
    fn flask_signature_with_default_secret_is_detected() {
        let matched = verify_flask_signed(FLASK).expect("match");
        assert_eq!(matched.secret, "dev");
    }

    #[test]
    fn django_signature_with_insecure_secret_is_detected() {
        let matched = verify_django_signed(DJANGO).expect("match");
        assert_eq!(matched.scheme, "django");
        assert_eq!(matched.secret, "django-insecure");
    }

    #[test]
    fn django_rejects_non_timestamp_and_wrong_secret() {
        assert!(verify_django_signed("a:b:c").is_none());
        assert!(verify_django_signed("payload:1700000000:wrongsig").is_none());
    }

    #[test]
    fn decodes_a_plain_django_session_payload() {
        let payload = general_purpose::STANDARD.encode(r#"{"uid":1,"role":"admin"}"#);
        let value = format!("{}:1700000000:sig", payload);
        let session = decode_django_session(&value).expect("session");
        assert_eq!(session["uid"], 1);
        assert_eq!(session["role"], "admin");
    }

    #[test]
    fn decodes_a_zlib_compressed_django_session() {
        use flate2::Compression;
        use flate2::write::ZlibEncoder;
        use std::io::Write;

        let json = br#"{"uid":7,"cart":["a","b"]}"#;
        let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(json).expect("compress");
        let compressed = encoder.finish().expect("finish");

        let mut outer = vec![b'.'];
        outer.extend_from_slice(general_purpose::STANDARD.encode(&compressed).as_bytes());
        let data = general_purpose::STANDARD.encode(&outer);
        let value = format!("{}:1700000000:sig", data);

        let session = decode_django_session(&value).expect("session");
        assert_eq!(session["uid"], 7);
        assert_eq!(session["cart"][1], "b");
    }

    #[test]
    fn session_decoder_rejects_non_session_values() {
        assert!(decode_django_session("not-a-session").is_none());
        assert!(decode_django_session("no-digits-here:sig").is_none());
        let value = format!(
            "{}:1700000000:sig",
            general_purpose::STANDARD.encode(b"nope")
        );
        assert!(decode_django_session(&value).is_none());
    }

    #[test]
    fn dispatcher_routes_each_family() {
        assert_eq!(
            verify_cookie_value(JWT).map(|m| m.scheme),
            Some("jwt-hs256")
        );
        assert_eq!(
            verify_cookie_value(EXPRESS).map(|m| m.scheme),
            Some("express")
        );
        assert_eq!(verify_cookie_value(FLASK).map(|m| m.scheme), Some("flask"));
        assert!(verify_cookie_value("opaque-value").is_none());
    }

    /// Offline crypto runs against attacker-controlled cookie values. Every
    /// entry point must be total and must never report a match it cannot prove.
    #[test]
    fn verifiers_never_panic_and_never_false_match_on_garbage() {
        let corpus: &[&str] = &[
            "",
            " ",
            ".",
            "..",
            "....",
            "s:",
            "s:.",
            "s:payload.",
            "\u{1f600}.\u{1f600}",
            "a.b.c.d.e.f",
            "%%%%",
            "eyJhbGciOiJIUzI1NiJ9..",
            &"a".repeat(10_000),
            &".".repeat(1_000),
            &"s:".repeat(1_000),
        ];
        for input in corpus {
            assert!(verify_cookie_value(input).is_none(), "matched {input:?}");
            assert!(verify_jwt(input).is_none());
            assert!(verify_express_signed(input).is_none());
            assert!(verify_flask_signed(input).is_none());
            assert!(verify_django_signed(input).is_none());
            let _ = decode_django_session(input);
        }
    }
}
