//! Independent egress verification through the managed local SOCKS5 gateway.
//!
//! The request is pinned to one SOCKS5H proxy. No HTTP, HTTPS, environment, or
//! direct-network fallback is configured. A positive result requires the Tor
//! Project check endpoint to return IsTor=true.

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use futures_util::StreamExt;
use thiserror::Error;

const TOR_CHECK_URL: &str = "https://check.torproject.org/api/ip";
const MAX_RESPONSE_BYTES: usize = 8 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(20);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressVerification {
    pub exit_ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EgressVerificationError {
    #[error("Tor egress verification failed: {0}")]
    Network(String),
    #[error("Tor check endpoint returned HTTP status {0}")]
    HttpStatus(u16),
    #[error("Tor check endpoint response exceeded the size limit")]
    ResponseTooLarge,
    #[error("Tor check endpoint returned an invalid response: {0}")]
    InvalidResponse(String),
    #[error("The observed exit address is not recognized as a Tor exit")]
    NotTor,
}

#[derive(Debug, serde::Deserialize)]
struct TorCheckResponse {
    #[serde(rename = "IsTor")]
    is_tor: bool,
    #[serde(rename = "IP")]
    ip: String,
}

/// Ask the Tor Project check endpoint through the supplied local SOCKS5H
/// gateway. Hostname resolution therefore remains on the Tor side.
pub async fn verify_tor_egress(
    socks_gateway: SocketAddr,
) -> Result<EgressVerification, EgressVerificationError> {
    if !socks_gateway.ip().is_loopback() || socks_gateway.port() == 0 {
        return Err(EgressVerificationError::Network(
            "The verification proxy must be a non-zero loopback SOCKS endpoint".to_owned(),
        ));
    }

    let proxy = reqwest::Proxy::all(format!("socks5h://{socks_gateway}"))
        .map_err(|error| EgressVerificationError::Network(error.to_string()))?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .user_agent("TorProxy/0.1.0")
        .build()
        .map_err(|error| EgressVerificationError::Network(error.to_string()))?;

    let response = client
        .get(TOR_CHECK_URL)
        .send()
        .await
        .map_err(|error| EgressVerificationError::Network(error.to_string()))?;

    if !response.status().is_success() {
        return Err(EgressVerificationError::HttpStatus(
            response.status().as_u16(),
        ));
    }

    if response
        .content_length()
        .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
    {
        return Err(EgressVerificationError::ResponseTooLarge);
    }

    let mut body = Vec::with_capacity(256);
    let mut stream = response.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk
            .map_err(|error| EgressVerificationError::Network(error.to_string()))?;
        if body.len().saturating_add(chunk.len()) > MAX_RESPONSE_BYTES {
            return Err(EgressVerificationError::ResponseTooLarge);
        }
        body.extend_from_slice(&chunk);
    }

    parse_tor_check_response(&body)
}

fn parse_tor_check_response(
    body: &[u8],
) -> Result<EgressVerification, EgressVerificationError> {
    let response: TorCheckResponse = serde_json::from_slice(body).map_err(|error| {
        EgressVerificationError::InvalidResponse(error.to_string())
    })?;
    let exit_ip = response.ip.parse::<IpAddr>().map_err(|error| {
        EgressVerificationError::InvalidResponse(format!(
            "The check endpoint returned an invalid IP address: {error}"
        ))
    })?;

    if !response.is_tor {
        return Err(EgressVerificationError::NotTor);
    }

    Ok(EgressVerification { exit_ip })
}

#[cfg(test)]
mod tests {
    use super::{EgressVerificationError, parse_tor_check_response};
    use std::net::IpAddr;

    #[test]
    fn recognizes_a_positive_tor_exit_response() {
        let result = parse_tor_check_response(br#"{"IsTor":true,"IP":"185.220.101.1"}"#)
            .expect("valid Tor check response");
        assert_eq!(
            result.exit_ip,
            "185.220.101.1".parse::<IpAddr>().expect("valid IP")
        );
    }

    #[test]
    fn rejects_a_non_tor_exit_response() {
        assert_eq!(
            parse_tor_check_response(br#"{"IsTor":false,"IP":"192.0.2.1"}"#),
            Err(EgressVerificationError::NotTor)
        );
    }

    #[test]
    fn rejects_missing_or_invalid_exit_addresses() {
        assert!(matches!(
            parse_tor_check_response(br#"{"IsTor":true}"#),
            Err(EgressVerificationError::InvalidResponse(_))
        ));
        assert!(matches!(
            parse_tor_check_response(br#"{"IsTor":true,"IP":"not-an-ip"}"#),
            Err(EgressVerificationError::InvalidResponse(_))
        ));
    }

    #[test]
    fn rejects_non_json_responses() {
        assert!(matches!(
            parse_tor_check_response(b"not-json"),
            Err(EgressVerificationError::InvalidResponse(_))
        ));
    }
}
