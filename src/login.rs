use std::{
    error::Error,
    fs::{self, File},
    io::{self, BufReader, BufWriter, Write},
};

use crate::{
    generate::generate_password,
    hasher::decrypt_blob,
    structs::Vault,
};

const PATH: &str = "data.json";

// ---------- storage ----------

/// Writes to a temporary file first, then replaces data.json in one step
pub fn save_vaults(vaults: &[Vault]) -> Result<(), Box<dyn Error>> {
    let tmp = format!("{PATH}.tmp");
    {
        let file = File::create(&tmp)?;
        let mut writer = BufWriter::new(file);
        serde_json::to_writer_pretty(&mut writer, vaults)?;
        writer.flush()?;
        writer.get_ref().sync_all()?;
    }
    fs::rename(&tmp, PATH)?;
    Ok(())
}

pub fn load_vaults() -> Result<Vec<Vault>, Box<dyn Error>> {
    let file = match File::open(PATH) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    };
    Ok(serde_json::from_reader(BufReader::new(file))?)
}

// ---------- lookups ----------

fn normalize_email(email: &str) -> String {
    email.trim().to_lowercase()
}

fn normalize_id(id: &str) -> String {
    id.trim().to_lowercase()
}

pub fn find_vault_by_email(email: &str) -> Result<Option<Vault>, Box<dyn Error>> {
    let email = normalize_email(email);
    Ok(load_vaults()?
        .into_iter()
        .find(|v| normalize_email(&v.vault_profile.email) == email))
}

/// Finds the vault with this id and checks the master password against it
pub fn validate_session_by_id(id: String, master_password: &str) -> Result<Option<Vault>, Box<dyn Error>> {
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

// ---------- sign-up and login ----------

/// Adds a new vault. Refuses if the email already has one.
pub fn save_login(mut new_vault: Vault) -> Result<(), Box<dyn Error>> {
    new_vault.vault_profile.email = normalize_email(&new_vault.vault_profile.email);

    let mut vaults = load_vaults()?;
    if vaults
        .iter()
        .any(|v| normalize_email(&v.vault_profile.email) == new_vault.vault_profile.email)
    {
        return Err("A vault already exists for this email. Please log in instead.".into());
    }

    vaults.push(new_vault);
    save_vaults(&vaults) // errors are returned, not printed and ignored
}

/// Asks for an email until it matches an existing account. "q" cancels.
fn ask_existing_email() -> Result<Vault, Box<dyn Error>> {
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

fn sign_up() -> Result<Vault, Box<dyn Error>> {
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
    save_login(vault)?;
    println!("Vault created");

    // Reload so the caller gets the stored copy
    find_vault_by_email(&email)?.ok_or_else(|| "Vault was not saved".into())
}

/// Sign-up or log-in. Returns the vault on success.
pub fn login() -> Result<Vault, Box<dyn Error>> {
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

// ---------- input ----------

/// Prints a label and returns one trimmed line of input
pub fn prompt(label: &str) -> Result<String, Box<dyn Error>> {
    print!("{label}");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    Ok(input.trim().to_string())
}

/// Same as prompt for now. Switch to rpassword to hide the input.
pub fn prompt_password(label: &str) -> Result<String, Box<dyn Error>> {
    prompt(label)
}
