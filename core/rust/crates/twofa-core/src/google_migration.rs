use crate::base32::encode_base32;
use crate::error::{CoreError, CoreResult};
use crate::model::{OtpAccount, OtpAccountInput, OtpAlgorithm, OtpType};
use base64::engine::general_purpose::{STANDARD, URL_SAFE};
use base64::Engine;
use percent_encoding::percent_decode_str;

pub fn parse_google_authenticator_migration_uri(value: &str) -> CoreResult<Vec<OtpAccount>> {
    let trimmed = value.trim();
    let scheme = "otpauth-migration://";
    if trimmed.len() < scheme.len() || !trimmed[..scheme.len()].eq_ignore_ascii_case(scheme) {
        return Err(CoreError::InvalidGoogleMigrationUri);
    }
    let without_scheme = &trimmed[scheme.len()..];
    let query_start = without_scheme.find('?');
    let host = query_start
        .map(|index| &without_scheme[..index])
        .unwrap_or(without_scheme)
        .to_ascii_lowercase();
    if host != "offline" {
        return Err(CoreError::UnsupportedGoogleMigrationHost);
    }
    let query = query_start
        .map(|index| &without_scheme[index + 1..])
        .unwrap_or("");
    let data = query
        .split('&')
        .filter_map(|part| part.split_once('='))
        .find(|(key, _)| key.eq_ignore_ascii_case("data"))
        .map(|(_, value)| value)
        .filter(|value| !value.trim().is_empty())
        .ok_or(CoreError::MissingGoogleMigrationData)?;

    let decoded_data = decode_query_value(data)?;
    let payload = decode_base64(&decoded_data)?;
    let accounts = MigrationPayloadReader::new(&payload).read()?;
    if accounts.is_empty() {
        return Err(CoreError::EmptyGoogleMigrationPayload);
    }
    Ok(accounts)
}

fn decode_query_value(value: &str) -> CoreResult<String> {
    let normalized = value.replace('+', " ");
    percent_decode_str(&normalized)
        .decode_utf8()
        .map(|value| value.replace(' ', "+").trim().to_string())
        .map_err(|_| CoreError::InvalidGoogleMigrationUri)
}

fn decode_base64(value: &str) -> CoreResult<Vec<u8>> {
    let padded = format!("{}{}", value, "=".repeat((4 - value.len() % 4) % 4));
    STANDARD
        .decode(padded.as_bytes())
        .or_else(|_| URL_SAFE.decode(padded.as_bytes()))
        .map_err(|_| CoreError::InvalidGoogleMigrationData)
}

struct MigrationPayloadReader<'a> {
    reader: ProtoReader<'a>,
}

impl<'a> MigrationPayloadReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            reader: ProtoReader::new(bytes),
        }
    }

    fn read(mut self) -> CoreResult<Vec<OtpAccount>> {
        let mut accounts = Vec::new();
        while self.reader.has_remaining() {
            let tag = self.reader.read_tag()?;
            if tag.field_number == 1 && tag.wire_type == WIRE_LENGTH_DELIMITED {
                accounts.push(read_otp_parameters(self.reader.read_length_delimited()?)?);
            } else {
                self.reader.skip(tag.wire_type)?;
            }
        }
        Ok(accounts)
    }
}

fn read_otp_parameters(bytes: &[u8]) -> CoreResult<OtpAccount> {
    let mut reader = ProtoReader::new(bytes);
    let mut secret = Vec::new();
    let mut name = String::new();
    let mut issuer = String::new();
    let mut algorithm_number = 1u64;
    let mut digits_number = 1u64;
    let mut type_number = 2u64;
    let mut counter = 0u64;

    while reader.has_remaining() {
        let tag = reader.read_tag()?;
        match tag.field_number {
            1 => secret = reader.read_length_delimited()?.to_vec(),
            2 => name = reader.read_string()?,
            3 => issuer = reader.read_string()?,
            4 => algorithm_number = reader.read_varint()?,
            5 => digits_number = reader.read_varint()?,
            6 => type_number = reader.read_varint()?,
            7 => counter = reader.read_varint()?,
            _ => reader.skip(tag.wire_type)?,
        }
    }

    if secret.is_empty() {
        return Err(CoreError::MissingSecret);
    }
    let (label_issuer, label_account) = split_label(name.trim());
    let canonical_issuer = if issuer.trim().is_empty() {
        label_issuer.unwrap_or_else(|| "Unknown".to_string())
    } else {
        issuer.trim().to_string()
    };
    if label_account.trim().is_empty() {
        return Err(CoreError::MissingAccount);
    }
    let token_type = parse_otp_type(type_number)?;
    OtpAccount::new(OtpAccountInput {
        issuer: canonical_issuer,
        account_name: label_account,
        secret,
        token_type,
        algorithm: parse_algorithm(algorithm_number)?,
        digits: parse_digits(digits_number)?,
        period_seconds: 30,
        counter: if token_type == OtpType::Hotp {
            counter
        } else {
            0
        },
    })
}

fn split_label(label: &str) -> (Option<String>, String) {
    if let Some(index) = label.find(':') {
        let issuer = label[..index].trim();
        let account_name = label[index + 1..].trim().to_string();
        (
            (!issuer.is_empty()).then(|| issuer.to_string()),
            account_name,
        )
    } else {
        (None, label.trim().to_string())
    }
}

fn parse_otp_type(value: u64) -> CoreResult<OtpType> {
    match value {
        0 | 2 => Ok(OtpType::Totp),
        1 => Ok(OtpType::Hotp),
        _ => Err(CoreError::UnsupportedType),
    }
}

fn parse_algorithm(value: u64) -> CoreResult<OtpAlgorithm> {
    match value {
        0 | 1 => Ok(OtpAlgorithm::Sha1),
        2 => Ok(OtpAlgorithm::Sha256),
        3 => Ok(OtpAlgorithm::Sha512),
        _ => Err(CoreError::UnsupportedAlgorithm),
    }
}

fn parse_digits(value: u64) -> CoreResult<u32> {
    match value {
        0 | 1 => Ok(6),
        2 => Ok(8),
        _ => Err(CoreError::InvalidDigits),
    }
}

struct ProtoReader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> ProtoReader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn has_remaining(&self) -> bool {
        self.offset < self.bytes.len()
    }

    fn read_tag(&mut self) -> CoreResult<ProtoTag> {
        let key = self.read_varint()?;
        Ok(ProtoTag {
            field_number: (key >> 3) as u32,
            wire_type: (key & 0x07) as u8,
        })
    }

    fn read_varint(&mut self) -> CoreResult<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        while shift < 64 {
            let byte = *self
                .bytes
                .get(self.offset)
                .ok_or(CoreError::InvalidProtobuf)?;
            self.offset += 1;
            result |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
        }
        Err(CoreError::InvalidProtobuf)
    }

    fn read_length_delimited(&mut self) -> CoreResult<&'a [u8]> {
        let length = self.read_varint()? as usize;
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or(CoreError::InvalidProtobuf)?;
        let output = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(output)
    }

    fn read_string(&mut self) -> CoreResult<String> {
        String::from_utf8(self.read_length_delimited()?.to_vec())
            .map_err(|_| CoreError::InvalidProtobuf)
    }

    fn skip(&mut self, wire_type: u8) -> CoreResult<()> {
        match wire_type {
            WIRE_VARINT => {
                self.read_varint()?;
            }
            WIRE_64_BIT => {
                self.offset = self
                    .offset
                    .checked_add(8)
                    .ok_or(CoreError::InvalidProtobuf)?;
            }
            WIRE_LENGTH_DELIMITED => {
                let length = self.read_varint()? as usize;
                self.offset = self
                    .offset
                    .checked_add(length)
                    .ok_or(CoreError::InvalidProtobuf)?;
            }
            WIRE_32_BIT => {
                self.offset = self
                    .offset
                    .checked_add(4)
                    .ok_or(CoreError::InvalidProtobuf)?;
            }
            _ => return Err(CoreError::InvalidProtobuf),
        }
        if self.offset > self.bytes.len() {
            return Err(CoreError::InvalidProtobuf);
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
struct ProtoTag {
    field_number: u32,
    wire_type: u8,
}

const WIRE_VARINT: u8 = 0;
const WIRE_64_BIT: u8 = 1;
const WIRE_LENGTH_DELIMITED: u8 = 2;
const WIRE_32_BIT: u8 = 5;

pub fn google_migration_account_secret_base32(account: &OtpAccount) -> CoreResult<String> {
    Ok(encode_base32(&account.secret)?
        .trim_end_matches('=')
        .to_string())
}
