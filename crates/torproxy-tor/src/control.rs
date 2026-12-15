use std::path::Path;
use std::time::Duration;

use hmac::{Hmac, Mac};
use rand::{RngCore, rngs::OsRng};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;

const CONTROL_COMMAND_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CONTROL_LINE_BYTES: usize = 16 * 1024;
const MAX_CONTROL_REPLY_LINES: usize = 64;
const SERVER_TO_CONTROLLER: &[u8] = b"Tor safe cookie authentication server-to-controller hash";
const CONTROLLER_TO_SERVER: &[u8] = b"Tor safe cookie authentication controller-to-server hash";

type HmacSha256 = Hmac<Sha256>;

pub(crate) struct TorControl {
    reader: BufReader<tokio::io::ReadHalf<TcpStream>>,
    writer: tokio::io::WriteHalf<TcpStream>,
}

#[derive(Debug)]
struct ControlReply {
    code: u16,
    lines: Vec<String>,
}

impl TorControl {
    pub(crate) async fn authenticate(
        stream: TcpStream,
        cookie_path: &Path,
    ) -> Result<Self, String> {
        let (read_half, write_half) = tokio::io::split(stream);
        let mut control = Self {
            reader: BufReader::new(read_half),
            writer: write_half,
        };

        let protocol = control.command("PROTOCOLINFO 1").await?;
        if protocol.code != 250 {
            return Err(format!(
                "Tor rejected PROTOCOLINFO with status {}",
                protocol.code
            ));
        }

        let methods = protocol
            .lines
            .iter()
            .find_map(|line| line.strip_prefix("AUTH "))
            .and_then(|line| field(line, "METHODS"))
            .ok_or_else(|| "Tor did not advertise ControlPort authentication methods".to_owned())?;

        if !methods.split(',').any(|method| method == "SAFECOOKIE") {
            return Err("Tor ControlPort does not support SAFECOOKIE authentication".to_owned());
        }

        let cookie = tokio::fs::read(cookie_path)
            .await
            .map_err(|error| format!("Could not read the Tor ControlPort cookie: {error}"))?;
        if cookie.len() != 32 {
            return Err("Tor ControlPort cookie must contain exactly 32 bytes".to_owned());
        }

        let mut client_nonce = [0_u8; 32];
        let mut rng = OsRng;
        rng.try_fill_bytes(&mut client_nonce)
            .map_err(|error| format!("Could not obtain secure random bytes: {error}"))?;

        let challenge = control
            .command(&format!(
                "AUTHCHALLENGE SAFECOOKIE {}",
                encode_hex(&client_nonce)
            ))
            .await?;

        if challenge.code != 250 {
            return Err(format!(
                "Tor rejected SAFECOOKIE challenge with status {}",
                challenge.code
            ));
        }

        let challenge_line = challenge
            .lines
            .iter()
            .find(|line| line.starts_with("AUTHCHALLENGE "))
            .ok_or_else(|| "Tor returned a malformed SAFECOOKIE challenge".to_owned())?;

        let server_hash = decode_hex(
            field(challenge_line, "SERVERHASH")
                .ok_or_else(|| "SAFECOOKIE response did not contain SERVERHASH".to_owned())?,
        )?;
        let server_nonce = decode_hex(
            field(challenge_line, "SERVERNONCE")
                .ok_or_else(|| "SAFECOOKIE response did not contain SERVERNONCE".to_owned())?,
        )?;

        if server_hash.len() != 32 || server_nonce.len() != 32 {
            return Err("SAFECOOKIE challenge values must contain 32 bytes".to_owned());
        }

        let mut server_message = Vec::with_capacity(
            SERVER_TO_CONTROLLER.len() + client_nonce.len() + server_nonce.len(),
        );
        server_message.extend_from_slice(SERVER_TO_CONTROLLER);
        server_message.extend_from_slice(&client_nonce);
        server_message.extend_from_slice(&server_nonce);
        let expected_server_hash = hmac_sha256(&cookie, &server_message);

        if expected_server_hash
            .as_slice()
            .ct_eq(server_hash.as_slice())
            .unwrap_u8()
            != 1
        {
            return Err("Tor ControlPort SAFECOOKIE server authentication failed".to_owned());
        }

        let mut client_message = Vec::with_capacity(
            CONTROLLER_TO_SERVER.len() + client_nonce.len() + server_nonce.len(),
        );
        client_message.extend_from_slice(CONTROLLER_TO_SERVER);
        client_message.extend_from_slice(&client_nonce);
        client_message.extend_from_slice(&server_nonce);
        let client_hash = hmac_sha256(&cookie, &client_message);

        let authenticated = control
            .command(&format!("AUTHENTICATE {}", encode_hex(&client_hash)))
            .await?;
        if authenticated.code != 250 {
            return Err(format!(
                "Tor ControlPort authentication failed with status {}",
                authenticated.code
            ));
        }

        Ok(control)
    }

    pub(crate) async fn bootstrap_status(&mut self) -> Result<(u8, String), String> {
        let response = self.command("GETINFO status/bootstrap-phase").await?;
        if response.code != 250 {
            return Err(format!(
                "Tor rejected bootstrap status query with code {}",
                response.code
            ));
        }

        let value = response
            .lines
            .iter()
            .find_map(|line| line.strip_prefix("status/bootstrap-phase="))
            .ok_or_else(|| "Tor did not return status/bootstrap-phase".to_owned())?;

        let progress = value
            .split_whitespace()
            .find_map(|part| part.strip_prefix("PROGRESS="))
            .and_then(|value| value.parse::<u8>().ok())
            .ok_or_else(|| "Tor returned an invalid bootstrap progress value".to_owned())?
            .min(100);

        let summary = value
            .split_once("SUMMARY=\"")
            .and_then(|(_, rest)| rest.split_once('"').map(|(summary, _)| summary.to_owned()))
            .unwrap_or_else(|| "Tor is bootstrapping".to_owned());

        Ok((progress, summary))
    }

    pub(crate) async fn signal_shutdown(&mut self) -> Result<(), String> {
        let reply = self.command("SIGNAL SHUTDOWN").await?;
        if reply.code == 250 {
            Ok(())
        } else {
            Err(format!(
                "Tor rejected graceful shutdown with status {}",
                reply.code
            ))
        }
    }

    pub(crate) async fn new_identity(&mut self) -> Result<(), String> {
        let reply = self.command("SIGNAL NEWNYM").await?;
        if reply.code == 250 {
            Ok(())
        } else {
            Err(format!("Tor rejected NEWNYM with status {}", reply.code))
        }
    }

    async fn command(&mut self, command: &str) -> Result<ControlReply, String> {
        if command.is_empty()
            || command.len() > 4_096
            || command
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
        {
            return Err("Refused an invalid Tor ControlPort command".to_owned());
        }

        timeout(CONTROL_COMMAND_TIMEOUT, self.command_inner(command))
            .await
            .map_err(|_| "Tor ControlPort command timed out".to_owned())?
    }

    async fn command_inner(&mut self, command: &str) -> Result<ControlReply, String> {
        self.writer
            .write_all(command.as_bytes())
            .await
            .map_err(|error| format!("Could not write to Tor ControlPort: {error}"))?;
        self.writer
            .write_all(b"\r\n")
            .await
            .map_err(|error| format!("Could not finish Tor ControlPort command: {error}"))?;
        self.writer
            .flush()
            .await
            .map_err(|error| format!("Could not flush Tor ControlPort command: {error}"))?;

        let mut reply_lines = Vec::new();
        let mut expected_code = None;
        for _ in 0..MAX_CONTROL_REPLY_LINES {
            let line = self.read_bounded_line().await?;
            if line.len() < 4 || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
                return Err("Tor returned a malformed ControlPort response".to_owned());
            }

            let code = line[..3]
                .parse::<u16>()
                .map_err(|_| "Tor returned an invalid ControlPort status code".to_owned())?;
            if expected_code.is_some_and(|expected| expected != code) {
                return Err("Tor mixed status codes in one ControlPort response".to_owned());
            }
            expected_code = Some(code);

            let separator = line.as_bytes()[3];
            if separator != b'-' && separator != b' ' {
                return Err("Tor returned an invalid ControlPort response separator".to_owned());
            }

            reply_lines.push(line[4..].to_owned());
            if separator == b' ' {
                return Ok(ControlReply {
                    code,
                    lines: reply_lines,
                });
            }
        }

        Err("Tor ControlPort response exceeded the line limit".to_owned())
    }

    async fn read_bounded_line(&mut self) -> Result<String, String> {
        let mut bytes = Vec::with_capacity(256);
        loop {
            let available = self
                .reader
                .fill_buf()
                .await
                .map_err(|error| format!("Could not read Tor ControlPort: {error}"))?;
            if available.is_empty() {
                return Err("Tor closed the ControlPort connection".to_owned());
            }

            let newline = available.iter().position(|byte| *byte == b'\n');
            let take = newline.map_or(available.len(), |position| position + 1);
            if bytes.len() + take > MAX_CONTROL_LINE_BYTES {
                return Err("Tor ControlPort line exceeded the permitted size".to_owned());
            }

            bytes.extend_from_slice(&available[..take]);
            self.reader.consume(take);
            if newline.is_some() {
                break;
            }
        }

        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        String::from_utf8(bytes).map_err(|_| "Tor ControlPort returned non-UTF-8 data".to_owned())
    }
}

fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    line.split_whitespace()
        .find_map(|part| part.strip_prefix(&format!("{key}=")))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts keys of every size");
    mac.update(message);
    let digest = mac.finalize().into_bytes();
    let mut output = [0_u8; 32];
    output.copy_from_slice(&digest);
    output
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn decode_hex(value: &str) -> Result<Vec<u8>, String> {
    if !value.len().is_multiple_of(2) || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err("Tor returned malformed hexadecimal SAFECOOKIE data".to_owned());
    }

    let (pairs, _) = value.as_bytes().as_chunks::<2>();
    pairs
        .iter()
        .map(|pair| {
            let high = (pair[0] as char)
                .to_digit(16)
                .ok_or_else(|| "Invalid hexadecimal digit".to_owned())?;
            let low = (pair[1] as char)
                .to_digit(16)
                .ok_or_else(|| "Invalid hexadecimal digit".to_owned())?;
            Ok(((high << 4) | low) as u8)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{SERVER_TO_CONTROLLER, decode_hex, encode_hex, field, hmac_sha256};

    #[test]
    fn hexadecimal_encoding_round_trips() {
        let bytes = [0, 1, 15, 16, 127, 128, 255];
        assert_eq!(decode_hex(&encode_hex(&bytes)).expect("valid hex"), bytes);
    }

    #[test]
    fn malformed_hex_is_rejected() {
        assert!(decode_hex("ABC").is_err());
        assert!(decode_hex("GG").is_err());
    }

    #[test]
    fn protocol_fields_are_parsed_without_reordering() {
        assert_eq!(
            field(
                "AUTHCHALLENGE SERVERHASH=ABCD SERVERNONCE=1234",
                "SERVERHASH"
            ),
            Some("ABCD")
        );
    }

    #[test]
    fn hmac_result_is_sha256_sized() {
        let digest = hmac_sha256(b"cookie", SERVER_TO_CONTROLLER);
        assert_eq!(digest.len(), 32);
    }
}
