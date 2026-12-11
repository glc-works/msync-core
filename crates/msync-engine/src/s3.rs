use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone)]
pub struct S3SignParams<'a> {
    pub method: &'a str,
    pub host: &'a str,
    pub canonical_uri: &'a str,
    pub canonical_query: &'a str,
    pub region: &'a str,
    pub access_key: &'a str,
    pub secret_key: &'a str,
    /// UTC timestamp in `YYYYMMDDTHHMMSSZ` format.
    pub amz_date: &'a str,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum S3SignError {
    #[error("Invalid amzDate '{0}' (expected ASCII YYYYMMDDTHHMMSSZ)")]
    InvalidAmzDate(String),
}

/// Pure-Rust AWS Signature V4 signer compatible with S3 / R2 / MinIO / Garage.
pub struct S3SigV4Signer;

impl S3SigV4Signer {
    pub fn try_sign_headers(
        params: &S3SignParams<'_>,
    ) -> Result<BTreeMap<String, String>, S3SignError> {
        if params.amz_date.len() < 8
            || !params.amz_date.is_ascii()
            || !params.amz_date.as_bytes()[..8]
                .iter()
                .all(|b| b.is_ascii_digit())
        {
            return Err(S3SignError::InvalidAmzDate(params.amz_date.to_string()));
        }
        let date_stamp = &params.amz_date[..8];
        let payload_hash = hex::encode(Sha256::digest(params.payload));

        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            params.host, payload_hash, params.amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            params.method,
            params.canonical_uri,
            params.canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );

        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", params.region);
        let canonical_request_hash = hex::encode(Sha256::digest(canonical_request.as_bytes()));
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            params.amz_date, credential_scope, canonical_request_hash
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", params.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, params.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            params.access_key, credential_scope, signed_headers, signature
        );

        let mut headers = BTreeMap::new();
        headers.insert("Authorization".into(), authorization);
        headers.insert("x-amz-date".into(), params.amz_date.into());
        headers.insert("x-amz-content-sha256".into(), payload_hash);
        Ok(headers)
    }

    pub fn sign_headers(params: &S3SignParams<'_>) -> BTreeMap<String, String> {
        Self::try_sign_headers(params).unwrap_or_default()
    }
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of any size");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

/// Extracts `<Key>` and `<CommonPrefixes><Prefix>` entries from an S3 ListObjectsV2 XML response.
pub fn parse_s3_list_objects_keys(xml: &str) -> Vec<String> {
    let mut results = Vec::new();
    for tag in ["Key", "Prefix"] {
        let open = format!("<{tag}>");
        let close = format!("</{tag}>");
        let mut cursor = xml;
        while let Some(start) = cursor.find(&open) {
            let after_open = &cursor[start + open.len()..];
            let Some(end) = after_open.find(&close) else {
                break;
            };
            let raw = after_open[..end].trim();
            if !raw.is_empty() {
                let decoded = raw
                    .replace("&lt;", "<")
                    .replace("&gt;", ">")
                    .replace("&quot;", "\"")
                    .replace("&apos;", "'")
                    .replace("&amp;", "&");
                if !results.contains(&decoded) {
                    results.push(decoded);
                }
            }
            cursor = &after_open[end + close.len()..];
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn produces_deterministic_aws_sigv4_authorization_header() {
        let headers = S3SigV4Signer::sign_headers(&S3SignParams {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            canonical_uri: "/test.txt",
            canonical_query: "",
            region: "us-east-1",
            access_key: "AKIAIOSFODNN7EXAMPLE",
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            amz_date: "20130524T000000Z",
            payload: b"",
        });

        assert_eq!(
            headers.get("x-amz-content-sha256").map(String::as_str),
            Some("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        );
        let auth = headers.get("Authorization").unwrap();
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature="
        ));
        assert_eq!(auth.rsplit('=').next().unwrap().len(), 64);
    }

    #[test]
    fn parses_s3_list_objects_v2_keys_and_prefixes() {
        let xml = r#"
            <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Prefix>devices/</Prefix>
                <Contents><Key>devices/dev-a/head.json</Key></Contents>
                <Contents><Key>devices/dev-b/head.json</Key></Contents>
                <CommonPrefixes><Prefix>devices/dev-c/</Prefix></CommonPrefixes>
            </ListBucketResult>
        "#;
        let keys = parse_s3_list_objects_keys(xml);
        assert!(keys.contains(&"devices/dev-a/head.json".to_string()));
        assert!(keys.contains(&"devices/dev-b/head.json".to_string()));
        assert!(keys.contains(&"devices/dev-c/".to_string()));
    }
}
