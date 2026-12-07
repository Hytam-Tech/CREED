use base64::{Engine as _, engine::general_purpose};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    hex::encode(digest)
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn aws_signing_key(secret: &str, date: &str, region: &str, service: &str) -> [u8; 32] {
    let k_date = hmac_sha256(format!("AWS4{}", secret).as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

pub fn aws_signature(signing_key: &[u8], string_to_sign: &str) -> String {
    hex::encode(hmac_sha256(signing_key, string_to_sign.as_bytes()))
}

pub fn aws_authorization_header(
    access_key: &str,
    date: &str,
    region: &str,
    service: &str,
    signed_headers: &str,
    signature: &str,
) -> String {
    let scope = format!("{}/{}/{}/aws4_request", date, region, service);
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, scope, signed_headers, signature
    )
}

pub fn aws_string_to_sign(amz_date: &str, scope: &str, canonical_request_hash: &str) -> String {
    format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date, scope, canonical_request_hash
    )
}

pub fn azure_string_to_sign(
    verb: &str,
    content_length: &str,
    content_type: &str,
    date: &str,
    canonicalized_headers: &str,
    canonicalized_resource: &str,
) -> String {
    let mut s = String::new();
    s.push_str(verb);
    s.push('\n');
    s.push('\n');
    s.push('\n');
    s.push_str(content_length);
    s.push('\n');
    s.push('\n');
    s.push_str(content_type);
    s.push('\n');
    s.push_str(date);
    s.push('\n');
    s.push('\n');
    s.push('\n');
    s.push('\n');
    s.push('\n');
    s.push('\n');
    s.push_str(canonicalized_headers);
    s.push_str(canonicalized_resource);
    s
}

pub fn azure_signature(key_b64: &str, string_to_sign: &str) -> Option<String> {
    let key = general_purpose::STANDARD.decode(key_b64).ok()?;
    let mac = hmac_sha256(&key, string_to_sign.as_bytes());
    Some(general_purpose::STANDARD.encode(mac))
}

pub fn azure_authorization_header(account: &str, signature_b64: &str) -> String {
    format!("SharedKey {}:{}", account, signature_b64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_hex_matches_known_vector() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn aws_signing_key_matches_aws_documented_vector() {
        let key = aws_signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20150830",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex::encode(key),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    #[test]
    fn aws_authorization_header_carries_scope_and_signed_headers() {
        let header = aws_authorization_header(
            "AKIDEXAMPLE",
            "20150830",
            "us-east-1",
            "sts",
            "host;x-amz-date",
            "deadbeef",
        );
        assert_eq!(
            header,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/sts/aws4_request, \
             SignedHeaders=host;x-amz-date, Signature=deadbeef"
        );
    }

    #[test]
    fn azure_string_to_sign_has_fixed_field_layout() {
        let s = azure_string_to_sign(
            "GET",
            "",
            "",
            "",
            "x-ms-date:Sun, 01 Jan 2023 00:00:00 GMT\nx-ms-version:2021-08-06\n",
            "/acct/\ncomp:list",
        );
        assert!(s.starts_with("GET\n\n\n\n\n\n\n\n\n\n\n\n"));
        assert!(s.ends_with("x-ms-version:2021-08-06\n/acct/\ncomp:list"));
    }

    #[test]
    fn azure_signature_is_deterministic_and_key_sensitive() {
        use base64::{Engine as _, engine::general_purpose};
        let key = general_purpose::STANDARD.encode([7u8; 32]);
        let a = azure_signature(&key, "GET\nabc").expect("valid base64 key");
        let b = azure_signature(&key, "GET\nabc").expect("valid base64 key");
        let c = azure_signature(&key, "GET\nxyz").expect("valid base64 key");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(
            general_purpose::STANDARD.decode(&a).unwrap().len(),
            32,
            "HMAC-SHA256 output is 32 bytes"
        );
    }

    #[test]
    fn azure_signature_rejects_non_base64_key() {
        assert!(azure_signature("not base64!!", "GET\nabc").is_none());
    }
}
