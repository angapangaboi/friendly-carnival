use crate::crypto;
use crate::storage;
use crate::vault::{Entry, Vault};
use clap::{Parser, Subcommand};
use std::io::{self, BufRead, IsTerminal, Write};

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
    #[command(hide = true)]
    Hint,
}

pub fn run(cli: Cli) -> Result<(), String> {
    match cli.command {
        Command::Init => init(),
        Command::Add { name } => add(name),
        Command::Get { name } => get(name),
        Command::List => list(),
        Command::Delete { name } => delete(name),
        Command::Unlock => unlock(),
        Command::Hint => {
            println!("{}", crypto::taunt());
            Ok(())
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
