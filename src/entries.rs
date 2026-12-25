// src/entries.rs
//
// Entry operations. Only "write" (create an entry) is included for now.
// Order of checks for every write: session, then master password, then input.
// The session only identifies the vault. It never decrypts anything.

use std::error::Error;

use crate::{
    generate::generate_id,
    hasher::encrypt_contents,
    login::{load_vaults, save_vaults, validate_session_by_id},
    sessions::require_session,
    structs::{Content, Vault, SECRET_QUESTIONS},
};

type BoxResult<T> = Result<T, Box<dyn Error>>;

/// What the user typed for a new entry. The command handler collects it.
pub struct NewEntry {
    pub title: String,
    pub body: String,
    pub question_index: usize, // 0, 1 or 2, matching SECRET_QUESTIONS
    pub secret_answer: String,
}

/// Session, then master password. Returns the vault the session points to.
fn authenticate(master_password: &str) -> BoxResult<Vault> {
    let session = require_session()?;
    let vault = validate_session_by_id(session.vault_id, master_password)?
        .ok_or("Wrong master password")?;
    Ok(vault)
}

/// Replaces the stored copy of this vault. Other vaults are left untouched.
fn save_vault(updated: Vault) -> BoxResult<()> {
    let mut vaults = load_vaults()?;
    let slot = vaults
        .iter_mut()
        .find(|v| v.vault_profile.vault_id == updated.vault_profile.vault_id)
        .ok_or("Vault not found")?;
    *slot = updated;
    save_vaults(&vaults)
}

/// Requires: session + master password.
/// Returns the id of the new entry.
pub fn create_entry(master_password: &str, new: NewEntry) -> BoxResult<String> {
    // 1. who is logged in, and does the password open their vault
    let mut vault = authenticate(master_password)?;

    // 2. validate the input before doing any encryption
    let title = new.title.trim();
    if title.is_empty() {
        return Err("Title cannot be empty".into());
    }
    if new.body.is_empty() {
        return Err("Entry content cannot be empty".into());
    }
    let question = SECRET_QUESTIONS
        .get(new.question_index)
        .ok_or("Choose a valid question (1, 2 or 3)")?;
    let secret_answer = new.secret_answer.trim();
    if secret_answer.is_empty() {
        return Err("Secret answer cannot be empty".into());
    }

    // 3. encrypt. encrypt_contents gives each field its own salt and nonce.
    let entry = Content {
        id: generate_id(16),
        title: title.to_string(),
        metadata: encrypt_contents(master_password.to_string(), new.body)?,
        secret_question: encrypt_contents(master_password.to_string(), question.to_string())?,
        secret_answer: encrypt_contents(master_password.to_string(), secret_answer.to_string())?,
    };

    // 4. add to the vault and save
    let id = entry.id.clone();
    vault.content.push(entry);
    save_vault(vault)?;
    Ok(id)
}
