//! The desktop document is a versioned binary envelope, never a URL.
//! Preserve the existing signed transcript and return-request protocol.
use data_encoding::BASE64URL_NOPAD;
use std::{fs, io::{Read, Write}, path::{Path,PathBuf}};

const MAGIC: &[u8] = b"OORTINV1";
const LIMIT: usize = 4096;
const INVALID: &str = "This invitation is incomplete or invalid. Ask for a fresh .oort file.";

pub fn encode(signed: &str) -> Result<Vec<u8>,String> {
    let compact = crate::ipc::links::parse(signed)?.compact_uri().map_err(|_| INVALID)?;
    let payload = compact.strip_prefix("oort://i/").ok_or(INVALID)?;
    let bytes = BASE64URL_NOPAD.decode(payload.as_bytes()).map_err(|_| INVALID)?;
    Ok([MAGIC, &bytes].concat())
}

pub fn decode(bytes: &[u8]) -> Result<String,String> {
    if bytes.len() > LIMIT { return Err(INVALID.into()); }
    let signed = if let Some(raw) = bytes.strip_prefix(MAGIC) {
        format!("oort://i/{}",BASE64URL_NOPAD.encode(raw))
    } else {
        // Keep existing 0.4 documents readable only inside the file importer.
        let old = std::str::from_utf8(bytes).map_err(|_| INVALID)?.trim();
        if !old.starts_with("oort://i/") && !old.starts_with("oort://invite/v1/") {
            return Err(INVALID.into());
        }
        old.to_owned()
    };
    crate::ipc::links::parse(&signed).map_err(|_| INVALID)?;
    Ok(signed)
}

pub fn extension_ok(path: &Path) -> bool {
    path.extension().is_some_and(|s| s.eq_ignore_ascii_case("oort"))
}

pub fn read(path: &Path) -> Result<String,String> {
    if !extension_ok(path) { return Err("Choose an .oort invitation file.".into()); }
    let meta = fs::symlink_metadata(path).map_err(|_| "Couldn’t find this invitation.")?;
    if !meta.is_file() || meta.len() > LIMIT as u64 { return Err(INVALID.into()); }
    let mut bytes = Vec::new();
    fs::File::open(path).and_then(|f| f.take(LIMIT as u64+1).read_to_end(&mut bytes))
        .map_err(|_| "Couldn’t read this invitation.")?;
    decode(&bytes)
}

pub fn save(mut path: PathBuf, bytes: &[u8]) -> Result<(),String> {
    if !extension_ok(&path) { path.as_mut_os_string().push(".oort"); }
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)] {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&path).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => "Choose a new filename to keep your existing file.",
        _ => "Couldn’t save here. Choose a different folder.",
    })?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(|_| "Couldn’t finish saving the invitation.".to_owned())
}

pub fn dialog() -> rfd::FileDialog {
    rfd::FileDialog::new().add_filter("Oort invitation", &["oort"])
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn document_roundtrip_and_legacy_import() {
        use crate::{sync::{FriendInvite,invite_signing_transcript}, vault::{test_schnorr_public_key,test_schnorr_sign}};
        let seed = [17;32];
        let pk = test_schnorr_public_key(&seed);
        let peer = [18;32];
        let dest = format!("{}.b32.i2p","a".repeat(52));
        let name = "春";
        let data = invite_signing_transcript(&dest,&pk,&peer,Some(name),None);
        let inv = FriendInvite::new_signed(dest,pk,peer,Some(name.into()),None,test_schnorr_sign(&seed,&data)).unwrap();
        let old = inv.compact_uri().unwrap();
        let mut bytes = encode(&old).unwrap();
        assert!(bytes.starts_with(MAGIC));
        assert_eq!(decode(&bytes).unwrap(),old);
        assert_eq!(decode(old.as_bytes()).unwrap(),old);
        let dir = std::env::temp_dir().join(format!("oort-doc-{}",std::process::id()));
        fs::create_dir(&dir).unwrap();
        let path = dir.join("Friend 春");
        save(path.clone(),&bytes).unwrap();
        let doc = path.with_extension("oort");
        assert!(save(doc.clone(),b"replacement").is_err());
        assert_eq!(read(&doc).unwrap(),old);
        fs::remove_file(doc).unwrap();
        fs::remove_dir(dir).unwrap();
        bytes[20] ^= 1;
        assert!(decode(&bytes).is_err());
        assert!(decode(&bytes[..7]).is_err());
        assert!(decode(&[0;4097]).is_err());
        assert!(decode(b"https://example.org").is_err());
        assert!(!extension_ok(Path::new("bad.oort.exe")));
    }
}
