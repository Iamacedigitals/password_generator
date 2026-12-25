use serde::{Deserialize, Serialize};
use std::{fs::{self, File}, io::{self, BufReader, BufWriter, Error, Write}, process::ExitCode};
use crate::{hasher::decrypt_blob, structs::{Content, Encryption_data, Profile, Vault}, generate::generate_password};
const PATH: &str = "data.json";

pub fn save_vaults(vaults: &[Vault]) -> Result<(), Box<dyn std::error::Error>> {
    let file = File::create(PATH)?;
    serde_json::to_writer_pretty(BufWriter::new(file), vaults)?;
    Ok(())
}

pub fn load_vaults() -> Result<Vec<Vault>, Box<dyn std::error::Error>> {
    let file = match File::open(PATH) {
        Ok(f) => f,
        // No file yet means no vaults yet
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(serde_json::from_reader(BufReader::new(file))?)
}

/// Keeps asking for an email until it matches an existing account.
/// Type "q" to cancel.
fn ask_existing_email() -> Result<Vault, Box<dyn std::error::Error>> {
    loop {
        let email = prompt("Enter your email (or q to cancel): ")?;
        if email.eq_ignore_ascii_case("q") {
            return Err("Login cancelled".into());
        }
        match find_vault_by_email(&email)? {
            Some(vault) => return Ok(vault),
            None => println!("No account found for that email. Check it and try again."),
        }
    }
}

fn sign_up() -> Result<Vault, Box<dyn std::error::Error>> {
    println!("Create new account!");
    let email = normalize_email(&prompt("Enter your email: ")?);
    let name = prompt("Enter your name: ")?;

    println!("Best practice is to use your own password.");
    let choice = prompt("(N - personal password) / (R - random password): ")?.to_lowercase();
    let password = match choice.as_str() {
        "n" => prompt_password(
            "Enter your personal password (min 8 characters, with an uppercase, lowercase and special character): ",
        )?,
        "r" => {
            let generated = generate_password(16);
            println!("Your generated password is: {generated}");
            println!("Save it now. It is needed to open this vault.");
            generated
        }
        _ => return Err("Invalid entry: choose N or R".into()),
    };

    let vault = Vault::new(name, email.clone(), password)?;
    save_login(vault)?; // refuses if the email already exists
    println!("Vault created");

    // Reload the saved vault so it can be returned without requiring Clone
    find_vault_by_email(&email)?.ok_or_else(|| "Vault was not saved".into())
}

pub fn login() -> Result<Vault, Box<dyn std::error::Error>> {
    println!("Hello User. Are you new here? If YES click (Y), if NO click (N)");
    let decision = prompt("(Y)/(N): ")?.to_lowercase();

    match decision.as_str() {
        "y" => sign_up(),
        "n" => {
            println!("Loading validation...");
            let vault = ask_existing_email()?;
            let password = prompt_password("Enter your password: ")?;

            if decrypt_blob(&password, &vault)? {
                println!(
                    "Account login successful: welcome back {}, id {}",
                    vault.vault_profile.name, vault.vault_profile.vault_id
                );
                Ok(vault)
            } else {
                Err("Login failed: wrong password".into())
            }
        }
        _ => Err("Invalid entry: please enter Y or N".into()),
    }
}

pub fn save_login(mut new_vault: Vault) -> Result<(), Box<dyn std::error::Error>> {
    new_vault.vault_profile.email = normalize_email(&new_vault.vault_profile.email);

    let mut vaults = load_vaults()?;

    if vaults.iter().any(|v| normalize_email(&v.vault_profile.email) == new_vault.vault_profile.email) {
        return Err("A vault already exists for this email. Please log in instead.".into());
    }

    vaults.push(new_vault);

    if let Err(e) = save_vaults(&vaults){
        println!("Failed to save vault: {e}");
        return Ok(())
    };
    Ok(())
}

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}
fn normalize_id(id: &str) -> String {
    id.trim().to_lowercase()
}

pub fn find_vault_by_email(email: &str) -> Result<Option<Vault>, Box<dyn std::error::Error>> {
    let email = normalize_email(email);
    Ok(load_vaults()?
        .into_iter()
        .find(|v| normalize_email(&v.vault_profile.email) == email))
}

pub fn validate_login(email: &str, master_password: &str) -> Result<Option<Vault>, Box<dyn std::error::Error>> {
    match find_vault_by_email(email)? {
        Some(vault) if decrypt_blob(master_password, &vault)? => Ok(Some(vault)),
        _ => Ok(None),
    }
}

pub fn validate_session_by_id(id: String, master_password: &str) -> Result<Option<Vault>, Box<dyn std::error::Error>> {
    let id = normalize_id(&id);
    let vaults = load_vaults()?;

    let Some(vault) = vaults
        .into_iter()
        .find(|v| normalize_id(&v.vault_profile.vault_id) == id)
    else {
        return Ok(None);
    };

    if decrypt_blob(master_password, &vault)? {
        Ok(Some(vault))
    } else {
        Ok(None)
    }
}


/// Prints a label and returns one trimmed line of input
pub fn prompt(label: &str) -> Result<String, Box<dyn std::error::Error>> {
    print!("{label}");
    io::stdout().flush()?; // makes the label appear before the user types
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

/// Same as prompt. Use rpassword instead if you want the password hidden while typing.
fn prompt_password(label: &str) -> Result<String, Box<dyn std::error::Error>> {
    prompt(label)
}