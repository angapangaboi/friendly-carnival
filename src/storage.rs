use crate::crypto;
use crate::vault::Vault;
use std::fs;
use std::path::PathBuf;

pub fn data_dir() -> PathBuf {
    let base = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    base.join(".local").join("share").join("passvault")
}

pub fn vault_path() -> PathBuf {
    data_dir().join("vault.bin")
}

pub fn priv_key_path() -> PathBuf {
    data_dir().join("id_rsa.priv.pem")
}

pub fn pub_key_path() -> PathBuf {
    data_dir().join("id_rsa.pub.pem")
}

pub fn sealed_path() -> PathBuf {
    data_dir().join("vault.sealed")
}

pub fn exists() -> bool {
    vault_path().exists()
}

pub fn save(vault: &Vault, password: &str) -> Result<(), String> {
    let path = vault_path();
    if let Some(p) = path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }
    let json = serde_json::to_vec(vault).map_err(|e| format!("serialize: {e}"))?;
    let blob = crypto::encrypt(&json, password)?;
    fs::write(&path, blob).map_err(|e| format!("write: {e}"))?;
    Ok(())
}

pub fn load(password: &str) -> Result<Vault, String> {
    let path = vault_path();
    let blob = fs::read(&path).map_err(|e| format!("read: {e}"))?;
    let json = crypto::decrypt(&blob, password)?;
    serde_json::from_slice(&json).map_err(|e| format!("deserialize: {e}"))
}
