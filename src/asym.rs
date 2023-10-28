use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use rand::RngCore;
use rsa::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use rsa::{Oaep, RsaPrivateKey, RsaPublicKey};
use sha2::Sha256;
use zeroize::Zeroize;

const RSA_BITS: usize = 2048;
const DATA_KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SEAL_MAGIC: &[u8; 4] = b"PVS1"; // passvault-sealed v1

pub fn generate_keypair(passphrase: &str) -> Result<(String, String), String> {
    let mut rng = rand::thread_rng();
    let priv_key = RsaPrivateKey::new(&mut rng, RSA_BITS)
        .map_err(|e| format!("rsa keygen: {e}"))?;
    let pub_key = RsaPublicKey::from(&priv_key);
    let priv_pem = priv_key
        .to_pkcs8_encrypted_pem(&mut rng, passphrase.as_bytes(), LineEnding::LF)
        .map_err(|e| format!("encode priv: {e}"))?
        .to_string();
    let pub_pem = pub_key
        .to_public_key_pem(LineEnding::LF)
        .map_err(|e| format!("encode pub: {e}"))?;
    Ok((priv_pem, pub_pem))
}

pub fn wrap(plaintext: &[u8], pub_pem: &str) -> Result<Vec<u8>, String> {
    let pub_key = RsaPublicKey::from_public_key_pem(pub_pem)
        .map_err(|e| format!("parse pub: {e}"))?;
    let mut rng = rand::thread_rng();

    let mut data_key = [0u8; DATA_KEY_LEN];
    rng.fill_bytes(&mut data_key);
    let mut nonce_bytes = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&data_key));
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| format!("aead encrypt: {e}"))?;

    let padding = Oaep::new::<Sha256>();
    let wrapped_key = pub_key
        .encrypt(&mut rng, padding, &data_key)
        .map_err(|e| format!("rsa encrypt: {e}"))?;
    data_key.zeroize();

    let mut out = Vec::with_capacity(4 + 2 + wrapped_key.len() + NONCE_LEN + ct.len());
    out.extend_from_slice(SEAL_MAGIC);
    let wlen = u16::try_from(wrapped_key.len()).map_err(|_| "wrapped key too big".to_string())?;
    out.extend_from_slice(&wlen.to_be_bytes());
    out.extend_from_slice(&wrapped_key);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn unwrap_with_der(blob: &[u8], priv_der: &[u8]) -> Result<Vec<u8>, String> {
    if blob.len() < 4 + 2 + NONCE_LEN {
        return Err("sealed blob too short".into());
    }
    let (magic, rest) = blob.split_at(4);
    if magic != SEAL_MAGIC {
        return Err("bad sealed magic".into());
    }
    let (wlen_bytes, rest) = rest.split_at(2);
    let wlen = u16::from_be_bytes([wlen_bytes[0], wlen_bytes[1]]) as usize;
    if rest.len() < wlen + NONCE_LEN {
        return Err("sealed blob truncated".into());
    }
    let (wrapped_key, rest) = rest.split_at(wlen);
    let (nonce_bytes, ct) = rest.split_at(NONCE_LEN);

    let priv_key = RsaPrivateKey::from_pkcs8_der(priv_der)
        .map_err(|e| format!("parse priv der: {e}"))?;
    let padding = Oaep::new::<Sha256>();
    let mut data_key = priv_key
        .decrypt(padding, wrapped_key)
        .map_err(|e| format!("rsa decrypt: {e}"))?;
    if data_key.len() != DATA_KEY_LEN {
        data_key.zeroize();
        return Err("wrapped key length mismatch".into());
    }
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&data_key));
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, ct)
        .map_err(|_| "wrong key or corrupted sealed blob".to_string());
    data_key.zeroize();
    pt
}

pub fn unwrap(blob: &[u8], priv_pem: &str, passphrase: &str) -> Result<Vec<u8>, String> {
    if blob.len() < 4 + 2 + NONCE_LEN {
        return Err("sealed blob too short".into());
    }
    let (magic, rest) = blob.split_at(4);
    if magic != SEAL_MAGIC {
        return Err("bad sealed magic".into());
    }
    let (wlen_bytes, rest) = rest.split_at(2);
    let wlen = u16::from_be_bytes([wlen_bytes[0], wlen_bytes[1]]) as usize;
    if rest.len() < wlen + NONCE_LEN {
        return Err("sealed blob truncated".into());
    }
    let (wrapped_key, rest) = rest.split_at(wlen);
    let (nonce_bytes, ct) = rest.split_at(NONCE_LEN);

    let priv_key = RsaPrivateKey::from_pkcs8_encrypted_pem(priv_pem, passphrase.as_bytes())
        .map_err(|e| format!("parse priv (wrong passphrase?): {e}"))?;
    let padding = Oaep::new::<Sha256>();
    let mut data_key = priv_key
        .decrypt(padding, wrapped_key)
        .map_err(|e| format!("rsa decrypt: {e}"))?;
    if data_key.len() != DATA_KEY_LEN {
        data_key.zeroize();
        return Err("wrapped key length mismatch".into());
    }

    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&data_key));
    let nonce = Nonce::from_slice(nonce_bytes);
    let pt = cipher
        .decrypt(nonce, ct)
        .map_err(|_| "wrong key or corrupted sealed blob".to_string());
    data_key.zeroize();
    pt
}
