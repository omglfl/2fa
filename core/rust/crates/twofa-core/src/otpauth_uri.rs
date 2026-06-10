use crate::base32::{decode_base32, encode_base32};
use crate::error::{CoreError, CoreResult};
use crate::model::{OtpAccount, OtpAccountInput, OtpAlgorithm, OtpType};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, CONTROLS};
use std::collections::HashMap;

const COMPONENT_ENCODE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'&')
    .add(b'+')
    .add(b'/')
    .add(b':')
    .add(b'<')
    .add(b'=')
    .add(b'>')
    .add(b'?')
    .add(b'@')
    .add(b'[')
    .add(b'\\')
    .add(b']')
    .add(b'^')
    .add(b'`')
    .add(b'{')
    .add(b'|')
    .add(b'}');

pub fn parse_otpauth_uri(value: &str) -> CoreResult<OtpAccount> {
    let trimmed = value.trim();
    let scheme = "otpauth://";
    if trimmed.len() < scheme.len() || !trimmed[..scheme.len()].eq_ignore_ascii_case(scheme) {
        return Err(CoreError::InvalidScheme);
    }
    let without_scheme = &trimmed[scheme.len()..];

    let slash_index = without_scheme.find('/').ok_or(CoreError::InvalidUri)?;
    let query_index = without_scheme.find('?').ok_or(CoreError::InvalidUri)?;
    if query_index <= slash_index + 1 {
        return Err(CoreError::InvalidUri);
    }

    let type_text = &without_scheme[..slash_index];
    let token_type = parse_type(type_text)?;
    let label = decode_component(&without_scheme[slash_index + 1..query_index], false)?
        .trim()
        .to_string();
    if label.is_empty() {
        return Err(CoreError::MissingAccount);
    }
    let query = parse_query(&without_scheme[query_index + 1..])?;
    let secret_text = query
        .get("secret")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or(CoreError::MissingSecret)?;
    let secret = decode_base32(secret_text).map_err(|_| CoreError::InvalidSecret)?;

    let (label_issuer, label_account) = split_label(&label);
    let issuer = query
        .get("issuer")
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned)
        .or(label_issuer)
        .or_else(|| {
            let trimmed = label_account.trim();
            (!trimmed.is_empty()).then(|| trimmed.to_string())
        })
        .ok_or(CoreError::MissingIssuer)?;
    let account_name = label_account.trim().to_string();
    if account_name.is_empty() {
        return Err(CoreError::MissingAccount);
    }

    OtpAccount::new(OtpAccountInput {
        issuer,
        account_name,
        secret,
        token_type,
        algorithm: parse_algorithm(query.get("algorithm"))?,
        digits: parse_digits(token_type, query.get("digits"))?,
        period_seconds: parse_period(query.get("period"))?,
        counter: if token_type == OtpType::Hotp {
            parse_counter(query.get("counter"))?
        } else {
            0
        },
    })
}

pub fn format_otpauth_uri(account: &OtpAccount) -> CoreResult<String> {
    account.validate()?;
    let type_path = match account.token_type {
        OtpType::Totp => "totp",
        OtpType::Hotp => "hotp",
        OtpType::Steam => "steam",
    };
    let label = encode_component(&format!(
        "{}:{}",
        account.issuer.trim(),
        account.account_name.trim()
    ));
    let mut query = vec![
        format!(
            "secret={}",
            encode_component(encode_base32(&account.secret)?.trim_end_matches('='))
        ),
        format!("issuer={}", encode_component(account.issuer.trim())),
    ];

    match account.token_type {
        OtpType::Totp => {
            query.push(format!("algorithm={}", format_algorithm(account.algorithm)));
            query.push(format!("digits={}", account.digits));
            query.push(format!("period={}", account.period_seconds));
        }
        OtpType::Hotp => {
            query.push(format!("algorithm={}", format_algorithm(account.algorithm)));
            query.push(format!("digits={}", account.digits));
            query.push(format!("counter={}", account.counter));
        }
        OtpType::Steam => {}
    }

    Ok(format!("otpauth://{type_path}/{label}?{}", query.join("&")))
}

fn parse_type(value: &str) -> CoreResult<OtpType> {
    match value.to_ascii_lowercase().as_str() {
        "totp" => Ok(OtpType::Totp),
        "hotp" => Ok(OtpType::Hotp),
        "steam" => Ok(OtpType::Steam),
        _ => Err(CoreError::UnsupportedType),
    }
}

fn split_label(label: &str) -> (Option<String>, String) {
    if let Some(index) = label.find(':') {
        let issuer = label[..index].trim();
        let account = label[index + 1..].trim();
        (
            (!issuer.is_empty()).then(|| issuer.to_string()),
            account.to_string(),
        )
    } else {
        (None, label.trim().to_string())
    }
}

fn parse_algorithm(value: Option<&String>) -> CoreResult<OtpAlgorithm> {
    match value.map(|value| value.trim().to_ascii_uppercase()) {
        None => Ok(OtpAlgorithm::Sha1),
        Some(value) if value.is_empty() || value == "SHA1" => Ok(OtpAlgorithm::Sha1),
        Some(value) if value == "SHA256" => Ok(OtpAlgorithm::Sha256),
        Some(value) if value == "SHA512" => Ok(OtpAlgorithm::Sha512),
        _ => Err(CoreError::UnsupportedAlgorithm),
    }
}

fn parse_digits(token_type: OtpType, value: Option<&String>) -> CoreResult<u32> {
    if token_type == OtpType::Steam {
        let digits = parse_optional_number(value, 5, CoreError::InvalidDigits)?;
        return if digits == 5 {
            Ok(digits)
        } else {
            Err(CoreError::InvalidDigits)
        };
    }
    let digits = parse_optional_number(value, 6, CoreError::InvalidDigits)?;
    if (6..=8).contains(&digits) {
        Ok(digits)
    } else {
        Err(CoreError::InvalidDigits)
    }
}

fn parse_period(value: Option<&String>) -> CoreResult<u64> {
    let period = parse_optional_number_u64(value, 30, CoreError::InvalidPeriod)?;
    if period >= 10 {
        Ok(period)
    } else {
        Err(CoreError::InvalidPeriod)
    }
}

fn parse_counter(value: Option<&String>) -> CoreResult<u64> {
    let value = value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
        .ok_or(CoreError::MissingCounter)?;
    if value.starts_with('-') {
        return Err(CoreError::InvalidCounter);
    }
    value.parse::<u64>().map_err(|_| CoreError::InvalidCounter)
}

fn parse_optional_number(
    value: Option<&String>,
    default: u32,
    error: CoreError,
) -> CoreResult<u32> {
    match value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    {
        None => Ok(default),
        Some(value) if value.starts_with('-') => Err(error),
        Some(value) => value.parse::<u32>().map_err(|_| error),
    }
}

fn parse_optional_number_u64(
    value: Option<&String>,
    default: u64,
    error: CoreError,
) -> CoreResult<u64> {
    match value
        .map(|value| value.trim())
        .filter(|value| !value.is_empty())
    {
        None => Ok(default),
        Some(value) if value.starts_with('-') => Err(error),
        Some(value) => value.parse::<u64>().map_err(|_| error),
    }
}

fn parse_query(raw_query: &str) -> CoreResult<HashMap<String, String>> {
    let mut result = HashMap::new();
    for parameter in raw_query.split('&').filter(|part| !part.is_empty()) {
        if let Some(index) = parameter.find('=') {
            let key = decode_component(&parameter[..index], true)?
                .trim()
                .to_ascii_lowercase();
            let value = decode_component(&parameter[index + 1..], true)?;
            result.insert(key, value);
        }
    }
    Ok(result)
}

fn decode_component(value: &str, plus_as_space: bool) -> CoreResult<String> {
    let normalized = if plus_as_space {
        value.replace('+', " ")
    } else {
        value.to_string()
    };
    percent_decode_str(&normalized)
        .decode_utf8()
        .map(|value| value.to_string())
        .map_err(|_| CoreError::InvalidUri)
}

fn encode_component(value: &str) -> String {
    utf8_percent_encode(value, COMPONENT_ENCODE_SET).to_string()
}

fn format_algorithm(algorithm: OtpAlgorithm) -> &'static str {
    match algorithm {
        OtpAlgorithm::Sha1 => "SHA1",
        OtpAlgorithm::Sha256 => "SHA256",
        OtpAlgorithm::Sha512 => "SHA512",
    }
}
