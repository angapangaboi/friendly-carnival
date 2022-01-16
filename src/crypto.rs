use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use argon2::Argon2;
use rand::RngCore;
use zeroize::Zeroize;

pub const SALT_LEN: usize = 16;
pub const NONCE_LEN: usize = 12;

const TAUNT_KEY: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
const TAUNT_CT: [u8; 39] = [
    0x8d, 0xe6, 0x93, 0xac, 0x8f, 0xac, 0xee, 0xc5,
    0xb0, 0xc2, 0xca, 0xb0, 0xa3, 0x90, 0xe5, 0xca,
    0xb6, 0xc8, 0xe1, 0x8d, 0xa3, 0x90, 0xdb, 0xcc,
    0xa7, 0xf2, 0xd5, 0x8a, 0xaf, 0x8e, 0xe5, 0xd2,
    0xb1, 0xc2, 0xd5, 0x86, 0xa4, 0x99, 0xc7,
];

pub fn taunt() -> String {
    let bytes: Vec<u8> = TAUNT_CT
        .iter()
        .enumerate()
        .map(|(i, b)| b ^ TAUNT_KEY[i % TAUNT_KEY.len()])
        .collect();
    String::from_utf8(bytes).unwrap_or_else(|_| String::from("?"))
}

pub fn derive_key(password: &str, salt: &[u8]) -> Result<[u8; 32], String> {
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|e| format!("kdf: {e}"))?;
    Ok(key)
}

pub fn encrypt(plaintext: &[u8], password: &str) -> Result<Vec<u8>, String> {
    let mut salt = [0u8; SALT_LEN];
    rand::thread_rng().fill_bytes(&mut salt);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let mut key_bytes = derive_key(password, &salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("encrypt: {e}"))?;
    key_bytes.zeroize();

    let mut out = Vec::with_capacity(SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt(blob: &[u8], password: &str) -> Result<Vec<u8>, String> {
    if blob.len() < SALT_LEN + NONCE_LEN {
        return Err("vault file too short".into());
    }
    let (salt, rest) = blob.split_at(SALT_LEN);
    let (nonce_bytes, ct) = rest.split_at(NONCE_LEN);

    let mut key_bytes = derive_key(password, salt)?;
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&key_bytes));
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, ct)
        .map_err(|_| "wrong password or corrupted vault".to_string());
    key_bytes.zeroize();
    pt
}
