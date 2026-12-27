#[path = "../../src/fastops.rs"]
mod fastops;
#[path = "../../src/sign.rs"]
mod sign;

use fastops::{SecretBytes, securezero};
use sign::{
    SignError, decode_hex_array, derive_release_public_key, encode_hex, generate_release_seed,
    parse_seed_hex, sign_release_payload, verify_release_signature,
};
use std::env;
use std::fs;
use std::process::ExitCode;

const SIGNING_KEY_ENV: &str = "OORT_RELEASE_SIGNING_KEY";

fn load_seed_from_env() -> Result<SecretBytes<32>, String> {
    let val = env::var(SIGNING_KEY_ENV)
        .map_err(|_| format!("{SIGNING_KEY_ENV} environment variable is not set"))?;
    let mut raw = val.into_bytes();
    let parsed = std::str::from_utf8(&raw)
        .map_err(|_| format!("{SIGNING_KEY_ENV} must be valid UTF-8 hex"))
        .and_then(|s| parse_seed_hex(s).map_err(|err| format!("{SIGNING_KEY_ENV}: {err}")));
    securezero(&mut raw);
    parsed
}

fn load_pubkey_arg(arg: &str) -> Result<[u8; 32], String> {
    let trimmed = arg.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return decode_hex_array::<32>(trimmed).map_err(|err| format!("invalid public key: {err}"));
    }
    let contents =
        fs::read_to_string(arg).map_err(|err| format!("failed to read public key file: {err}"))?;
    decode_hex_array::<32>(contents.trim()).map_err(|err| format!("invalid public key file: {err}"))
}

fn run(args: &[String]) -> Result<(), String> {
    let Some(cmd) = args.get(1).map(String::as_str) else {
        return Err(
            "usage: oortsign <keygen|pubkey|sign <in> <out.sig> [label]|verify <in> <sig> <pubkey>>"
                .to_owned(),
        );
    };

    match cmd {
        "keygen" => {
            if args.len() != 2 {
                return Err("usage: oortsign keygen".to_owned());
            }
            let mut seed = generate_release_seed().map_err(|err| err.to_string())?;
            let pubkey = derive_release_public_key(&seed).map_err(|err| err.to_string())?;
            let mut seed_hex = encode_hex(seed.as_slice());
            let pub_hex = encode_hex(&pubkey);
            println!("OORT_RELEASE_SIGNING_KEY={seed_hex}");
            println!("OORT_RELEASE_PUBLIC_KEY={pub_hex}");
            eprintln!(
                "Store OORT_RELEASE_SIGNING_KEY offline and as a GitHub Actions secret for tagged releases."
            );
            // Clear the in-memory hex copy of the signing seed before exiting.
            let mut hex_bytes = std::mem::take(&mut seed_hex).into_bytes();
            securezero(&mut hex_bytes);
            seed.zeroize();
            Ok(())
        }
        "pubkey" => {
            if args.len() != 2 {
                return Err("usage: oortsign pubkey".to_owned());
            }
            let mut seed = load_seed_from_env()?;
            let pubkey = derive_release_public_key(&seed).map_err(|err| err.to_string())?;
            seed.zeroize();
            println!("{}", encode_hex(&pubkey));
            Ok(())
        }
        "sign" => {
            if args.len() != 4 && args.len() != 5 {
                return Err(
                    "usage: oortsign sign <input-file> <output-sig-file> [label]".to_owned(),
                );
            }
            let input_path = &args[2];
            let output_path = &args[3];
            let label = args.get(4).map(String::as_str).unwrap_or("release");

            let mut seed = load_seed_from_env()?;
            let payload = fs::read(input_path)
                .map_err(|err| format!("failed to read {input_path}: {err}"))?;
            let sig =
                sign_release_payload(&seed, label, &payload).map_err(|err| err.to_string())?;
            seed.zeroize();

            fs::write(output_path, sig.to_armor())
                .map_err(|err| format!("failed to write {output_path}: {err}"))?;
            Ok(())
        }
        "verify" => {
            if args.len() != 5 {
                return Err(
                    "usage: oortsign verify <input-file> <sig-file> <pubkey-hex-or-file>"
                        .to_owned(),
                );
            }
            let input_path = &args[2];
            let sig_path = &args[3];
            let pubkey_arg = &args[4];

            let payload = fs::read(input_path)
                .map_err(|err| format!("failed to read {input_path}: {err}"))?;
            let sig_text = fs::read_to_string(sig_path)
                .map_err(|err| format!("failed to read {sig_path}: {err}"))?;
            let pubkey = load_pubkey_arg(pubkey_arg)?;

            let verified = verify_release_signature(&payload, &sig_text, &pubkey)
                .map_err(|err: SignError| format!("verification failed: {err}"))?;
            println!(
                "VALID label={} blake3={}",
                verified.label,
                encode_hex(&verified.blake3)
            );
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("oortsign: {err}");
            ExitCode::FAILURE
        }
    }
}
