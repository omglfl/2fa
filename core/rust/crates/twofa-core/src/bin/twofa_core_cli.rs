use serde_json::Value;
use std::env;
use std::io::{self, Read};
use std::process;
use twofa_core::facade::{
    twofa_build_webdav_conflicts, twofa_decode_encrypted_backup, twofa_decode_plaintext_import,
    twofa_encode_encrypted_backup, twofa_format_otpauth_uri, twofa_generate_otp,
    twofa_merge_webdav_snapshot, twofa_parse_google_migration, twofa_parse_otpauth_uri,
    twofa_seconds_remaining,
};

fn main() {
    let mut args = env::args().skip(1);
    let command = args.next().unwrap_or_default();
    let output = match command.as_str() {
        "generate-otp" => {
            let epoch_seconds = parse_epoch(args.next());
            let input = read_stdin();
            twofa_generate_otp(&input, epoch_seconds)
        }
        "seconds-remaining" => {
            let epoch_seconds = parse_epoch(args.next());
            let input = read_stdin();
            twofa_seconds_remaining(&input, epoch_seconds)
        }
        "parse-otpauth-uri" => twofa_parse_otpauth_uri(&required_arg(args.next(), "uri")),
        "format-otpauth-uri" => {
            let input = read_stdin();
            twofa_format_otpauth_uri(&input)
        }
        "parse-google-migration" => twofa_parse_google_migration(&required_arg(args.next(), "uri")),
        "decode-plaintext-import" => {
            let input = read_stdin();
            twofa_decode_plaintext_import(&input)
        }
        "decode-encrypted-backup" => {
            let password = required_arg(args.next(), "password");
            let input = read_stdin();
            twofa_decode_encrypted_backup(&input, &password)
        }
        "encode-encrypted-backup" => {
            let password = required_arg(args.next(), "password");
            let input = read_stdin();
            twofa_encode_encrypted_backup(&input, &password)
        }
        "merge-webdav-snapshot" => {
            let input = read_stdin();
            let (local, remote) = read_snapshot_pair(&input);
            let root: Value = serde_json::from_str(&input).expect("snapshot pair JSON");
            twofa_merge_webdav_snapshot(&local, &remote, &root["options"].to_string())
        }
        "build-webdav-conflicts" => {
            let last_sync_json = args.next().unwrap_or_else(|| "null".to_string());
            let input = read_stdin();
            let (local, remote) = read_snapshot_pair(&input);
            twofa_build_webdav_conflicts(&local, &remote, &last_sync_json)
        }
        _ => {
            eprintln!(
                "usage: twofa_core_cli <generate-otp|seconds-remaining|parse-otpauth-uri|format-otpauth-uri|parse-google-migration|decode-plaintext-import|decode-encrypted-backup|encode-encrypted-backup|build-webdav-conflicts>"
            );
            process::exit(2);
        }
    };
    println!("{output}");
}

fn parse_epoch(value: Option<String>) -> u64 {
    required_arg(value, "epoch_seconds")
        .parse()
        .unwrap_or_else(|_| {
            eprintln!("invalid epoch_seconds");
            process::exit(2);
        })
}

fn required_arg(value: Option<String>, name: &str) -> String {
    value.unwrap_or_else(|| {
        eprintln!("missing {name}");
        process::exit(2);
    })
}

fn read_stdin() -> String {
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .unwrap_or_else(|error| {
            eprintln!("failed to read stdin: {error}");
            process::exit(2);
        });
    input
}

fn read_snapshot_pair(input: &str) -> (String, String) {
    let value: Value = serde_json::from_str(input).unwrap_or_else(|error| {
        eprintln!("invalid snapshot pair json: {error}");
        process::exit(2);
    });
    let object = value.as_object().unwrap_or_else(|| {
        eprintln!("snapshot pair must be a json object");
        process::exit(2);
    });
    let local = object.get("local").unwrap_or_else(|| {
        eprintln!("missing local snapshot");
        process::exit(2);
    });
    let remote = object.get("remote").unwrap_or_else(|| {
        eprintln!("missing remote snapshot");
        process::exit(2);
    });
    (local.to_string(), remote.to_string())
}
