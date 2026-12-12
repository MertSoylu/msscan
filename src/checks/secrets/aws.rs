//! AWS Signature Version 4 for a single read-only call: STS GetCallerIdentity
//! (the AWS "whoami"; it needs no permissions and changes nothing).

use crate::http::Request;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use url::Url;

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// The SigV4 signing key for `date` (YYYYMMDD), region and service.
pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac(&k_date, region.as_bytes());
    let k_service = hmac(&k_region, service.as_bytes());
    hmac(&k_service, b"aws4_request")
}

pub const STS_BODY: &str = "Action=GetCallerIdentity&Version=2011-06-15";

/// A signed `GetCallerIdentity` request. `amz_date` is `YYYYMMDDTHHMMSSZ`.
pub fn get_caller_identity(endpoint: &Url, key_id: &str, secret: &str, amz_date: &str) -> Request {
    let date = &amz_date[..8];
    let region = "us-east-1";
    let service = "sts";
    let host = match endpoint.port() {
        Some(p) => format!("{}:{p}", endpoint.host_str().unwrap_or_default()),
        None => endpoint.host_str().unwrap_or_default().to_string(),
    };
    let content_type = "application/x-www-form-urlencoded; charset=utf-8";
    let path = if endpoint.path().is_empty() {
        "/"
    } else {
        endpoint.path()
    };
    let canonical = format!(
        "POST\n{path}\n\ncontent-type:{content_type}\nhost:{host}\nx-amz-date:{amz_date}\n\ncontent-type;host;x-amz-date\n{}",
        sha256_hex(STS_BODY.as_bytes())
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        sha256_hex(canonical.as_bytes())
    );
    let signature = hex::encode(hmac(
        &signing_key(secret, date, region, service),
        to_sign.as_bytes(),
    ));
    Request::post_raw(endpoint.clone(), content_type, STS_BODY)
        .header("X-Amz-Date", amz_date)
        .header(
            "Authorization",
            format!(
                "AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders=content-type;host;x-amz-date, Signature={signature}"
            ),
        )
}

pub fn amz_date_now() -> String {
    let f = time::macros::format_description!("[year][month][day]T[hour][minute][second]Z");
    time::OffsetDateTime::now_utc()
        .format(&f)
        .unwrap_or_else(|_| "19700101T000000Z".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_key_matches_aws_documentation_vector() {
        // "Examples of how to derive a signing key for Signature Version 4", AWS docs.
        let k = signing_key(
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20120215",
            "us-east-1",
            "iam",
        );
        assert_eq!(
            hex::encode(k),
            "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
        );
    }

    #[test]
    fn request_shape() {
        let r = get_caller_identity(
            &Url::parse("https://sts.amazonaws.com/").unwrap(),
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            "20240101T000000Z",
        );
        assert_eq!(r.method, "POST");
        let auth = &r
            .headers
            .iter()
            .find(|(k, _)| k == "Authorization")
            .unwrap()
            .1;
        assert!(auth.starts_with(
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20240101/us-east-1/sts/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature="
        ));
        assert_eq!(auth.rsplit('=').next().unwrap().len(), 64);
        assert_eq!(amz_date_now().len(), 16);
    }
}
