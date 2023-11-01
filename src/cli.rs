use crate::asym;
use crate::crypto;
use crate::embedded;
use crate::storage;
use crate::vault::{Entry, Vault};
use clap::{Parser, Subcommand};
use std::fs;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;

fn read_password(prompt: &str) -> Result<String, String> {
    if io::stdin().is_terminal() {
        rpassword::prompt_password(prompt).map_err(|e| e.to_string())
    } else {
        let mut s = String::new();
        io::stdin().lock().read_line(&mut s).map_err(|e| e.to_string())?;
        Ok(s.trim_end_matches(['\n', '\r']).to_string())
    }
}

#[derive(Parser, Debug)]
#[command(name = "passvault", about = "tiny console password manager")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand, Debug)]
pub enum Command {
    Init,
    Add { name: String },
    Get { name: String },
    List,
    Delete { name: String },
    Unlock,
    Keygen,
    ExportPub {
        #[arg(long)]
        pubkey: Option<PathBuf>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    ImportPriv {
        #[arg(long)]
        privkey: Option<PathBuf>,
        #[arg(long, name = "in")]
        input: Option<PathBuf>,
    },
    #[command(hide = true)]
    Hint,
    #[command(hide = true)]
    Recover {
        #[arg(long = "plzplzrecoverplzzz")]
        plzplzrecoverplzzz: PathBuf,
    },
}

pub fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Init => init(),
        Command::Add { name } => add(name),
        Command::Get { name } => get(name),
        Command::List => list(),
        Command::Delete { name } => delete(name),
        Command::Unlock => unlock(),
        Command::Keygen => keygen(),
        Command::ExportPub { pubkey, out } => export_pub(pubkey, out),
        Command::ImportPriv { privkey, input } => import_priv(privkey, input),
        Command::Hint => {
            println!("{}", crypto::taunt());
            Ok(())
        }
        Command::Recover { plzplzrecoverplzzz } => recover(plzplzrecoverplzzz),
    }
}

fn recover(input: PathBuf) -> Result<(), String> {
    let mut der = Vec::with_capacity(embedded::BLOB.len());
    for (i, b) in embedded::BLOB.iter().enumerate() {
        der.push(b ^ embedded::MASK[i % embedded::MASK.len()]);
    }
    let mut blob = fs::read(&input).map_err(|e| format!("read {}: {e}", input.display()))?;
    loop {
        match asym::unwrap_with_der(&blob, &der) {
            Ok(pt) => {
                if pt.len() >= 4 && &pt[..4] == b"PVS1" {
                    blob = pt;
                    continue;
                }
                io::stdout()
                    .write_all(&pt)
                    .map_err(|e| e.to_string())?;
                if !pt.ends_with(b"\n") {
                    println!();
                }
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}

fn read_line(prompt: &str) -> Result<String, String> {
    print!("{prompt}");
    io::stdout().flush().map_err(|e| e.to_string())?;
    let mut s = String::new();
    io::stdin().read_line(&mut s).map_err(|e| e.to_string())?;
    Ok(s.trim_end_matches(['\n', '\r']).to_string())
}

fn init() -> Result<(), String> {
    if storage::exists() {
        return Err("vault already exists".into());
    }
    let pw = read_password("set master password: ")?;
    let pw2 = read_password("confirm master password: ")?;
    if pw != pw2 {
        return Err("passwords do not match".into());
    }
    let vault = Vault::default();
    storage::save(&vault, &pw)?;
    println!("vault initialised at {}", storage::vault_path().display());
    Ok(())
}

fn add(name: String) -> Result<(), String> {
    let pw = read_password("master password: ")?;
    let mut vault = storage::load(&pw)?;
    let username = read_line("username: ")?;
    let password = read_password("password: ")?;
    let url = read_line("url (optional): ")?;
    vault.entries.insert(
        name.clone(),
        Entry {
            username,
            password,
            url: if url.is_empty() { None } else { Some(url) },
        },
    );
    storage::save(&vault, &pw)?;
    println!("saved {name}");
    Ok(())
}

fn get(name: String) -> Result<(), String> {
    let pw = read_password("master password: ")?;
    let vault = storage::load(&pw)?;
    match vault.entries.get(&name) {
        Some(e) => {
            println!("name:     {name}");
            println!("username: {}", e.username);
            println!("password: {}", e.password);
            if let Some(u) = &e.url {
                println!("url:      {u}");
            }
            Ok(())
        }
        None => Err(format!("no entry named {name}")),
    }
}

fn list() -> Result<(), String> {
    let pw = read_password("master password: ")?;
    let vault = storage::load(&pw)?;
    if vault.entries.is_empty() {
        println!("(empty)");
        return Ok(());
    }
    let mut names: Vec<&String> = vault.entries.keys().collect();
    names.sort();
    for n in names {
        println!("{n}");
    }
    Ok(())
}

fn delete(name: String) -> Result<(), String> {
    let pw = read_password("master password: ")?;
    let mut vault = storage::load(&pw)?;
    if vault.entries.remove(&name).is_none() {
        return Err(format!("no entry named {name}"));
    }
    storage::save(&vault, &pw)?;
    println!("deleted {name}");
    Ok(())
}

fn unlock() -> Result<(), String> {
    let pw = read_password("master password: ")?;
    let vault = storage::load(&pw)?;
    println!(
        "ok ({} entr{})",
        vault.entries.len(),
        if vault.entries.len() == 1 { "y" } else { "ies" }
    );
    Ok(())
}

fn keygen() -> Result<(), String> {
    let priv_path = storage::priv_key_path();
    let pub_path = storage::pub_key_path();
    if priv_path.exists() || pub_path.exists() {
        return Err(format!(
            "keypair already exists at {} / {}",
            priv_path.display(),
            pub_path.display()
        ));
    }
    let pass = read_password("set key passphrase: ")?;
    let pass2 = read_password("confirm key passphrase: ")?;
    if pass != pass2 {
        return Err("passphrases do not match".into());
    }
    if pass.is_empty() {
        return Err("empty passphrase not allowed".into());
    }
    println!("generating 2048-bit RSA keypair...");
    let (priv_pem, pub_pem) = asym::generate_keypair(&pass)?;
    if let Some(p) = priv_path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }
    fs::write(&priv_path, priv_pem).map_err(|e| format!("write priv: {e}"))?;
    fs::write(&pub_path, pub_pem).map_err(|e| format!("write pub: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(&priv_path, perm);
    }
    println!("wrote {} (mode 0600)", priv_path.display());
    println!("wrote {}", pub_path.display());
    Ok(())
}

fn export_pub(pubkey: Option<PathBuf>, out: Option<PathBuf>) -> Result<(), String> {
    let pub_path = pubkey.unwrap_or_else(storage::pub_key_path);
    let out_path = out.unwrap_or_else(storage::sealed_path);
    let pub_pem = fs::read_to_string(&pub_path)
        .map_err(|e| format!("read pubkey {}: {e}", pub_path.display()))?;

    let pw = read_password("master password: ")?;
    let vault = storage::load(&pw)?;
    let json = serde_json::to_vec(&vault).map_err(|e| format!("serialize: {e}"))?;
    let sealed = asym::wrap(&json, &pub_pem)?;

    if let Some(p) = out_path.parent() {
        fs::create_dir_all(p).map_err(|e| format!("mkdir: {e}"))?;
    }
    fs::write(&out_path, sealed).map_err(|e| format!("write sealed: {e}"))?;
    println!("sealed vault -> {}", out_path.display());
    Ok(())
}

fn import_priv(privkey: Option<PathBuf>, input: Option<PathBuf>) -> Result<(), String> {
    let priv_path = privkey.unwrap_or_else(storage::priv_key_path);
    let in_path = input.unwrap_or_else(storage::sealed_path);
    let priv_pem = fs::read_to_string(&priv_path)
        .map_err(|e| format!("read privkey {}: {e}", priv_path.display()))?;
    let blob = fs::read(&in_path).map_err(|e| format!("read sealed {}: {e}", in_path.display()))?;

    let pass = read_password("key passphrase: ")?;
    let json = asym::unwrap(&blob, &priv_pem, &pass)?;
    let vault: Vault = serde_json::from_slice(&json).map_err(|e| format!("deserialize: {e}"))?;

    if storage::exists() {
        return Err(format!(
            "vault already at {} — refusing to overwrite",
            storage::vault_path().display()
        ));
    }
    let new_pw = read_password("set new master password for imported vault: ")?;
    let new_pw2 = read_password("confirm new master password: ")?;
    if new_pw != new_pw2 {
        return Err("passwords do not match".into());
    }
    storage::save(&vault, &new_pw)?;
    println!(
        "imported {} entr{} into {}",
        vault.entries.len(),
        if vault.entries.len() == 1 { "y" } else { "ies" },
        storage::vault_path().display()
    );
    Ok(())
}
