// src/entries.rs
//
// Entry operations. Order of checks for every operation:
//   session  ->  master password  ->  secret answer (update only)  ->  the change
// The session only identifies the vault. It never decrypts anything.

use std::error::Error;

use crate::{
    generate::generate_id,
    hasher::{decrypt_contents, encrypt_contents},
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

// ---------- helpers ----------

/// Session, then master password. Returns the vault the session points to.
fn authenticate(master_password: &str) -> BoxResult<Vault> {
    let session = require_session()?;
    let vault = validate_session_by_id(session.vault_id, master_password)?
        .ok_or("Wrong master password")?;
    Ok(vault)
}

fn load_vault_by_id(vault_id: &str) -> BoxResult<Vault> {
    let vault = load_vaults()?
        .into_iter()
        .find(|v| v.vault_profile.vault_id == vault_id)
        .ok_or("Vault not found")?;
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

fn entry_index(vault: &Vault, entry_id: &str) -> BoxResult<usize> {
    vault
        .content
        .iter()
        .position(|c| c.id == entry_id)
        .ok_or_else(|| "Entry not found".into())
}

/// Compares the typed answer with the stored one. Case and surrounding spaces are ignored.
fn verify_secret_answer(entry: &Content, master_password: &str, answer: &str) -> BoxResult<()> {
    let stored = decrypt_contents(master_password, &entry.secret_answer)?;
    if stored.trim().eq_ignore_ascii_case(answer.trim()) {
        Ok(())
    } else {
        Err("Secret answer does not match".into())
    }
}

// ---------- write (from the previous layer) ----------

/// Requires: session + master password.
/// Returns the id of the new entry.
pub fn create_entry(master_password: &str, new: NewEntry) -> BoxResult<String> {
    let mut vault = authenticate(master_password)?;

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

    let entry = Content {
        id: generate_id(16),
        title: title.to_string(),
        metadata: encrypt_contents(master_password.to_string(), new.body)?,
        secret_question: encrypt_contents(master_password.to_string(), question.to_string())?,
        secret_answer: encrypt_contents(master_password.to_string(), secret_answer.to_string())?,
    };

    let id = entry.id.clone();
    vault.content.push(entry);
    save_vault(vault)?;
    Ok(id)
}

// ---------- list (session only) ----------

/// Requires: session only. Returns (id, title) pairs, never decrypted content.
pub fn list_entries() -> BoxResult<Vec<(String, String)>> {
    let session = require_session()?;
    let vault = load_vault_by_id(&session.vault_id)?;
    Ok(vault
        .content
        .iter()
        .map(|c| (c.id.clone(), c.title.clone()))
        .collect())
}

// ---------- read ----------

/// Requires: session + master password.
/// Returns the secret question, so the user knows what to answer before updating.
pub fn get_secret_question(master_password: &str, entry_id: &str) -> BoxResult<String> {
    let vault = authenticate(master_password)?;
    let entry = &vault.content[entry_index(&vault, entry_id)?];
    decrypt_contents(master_password, &entry.secret_question)
}

/// Requires: session + master password + secret answer.
/// The answer is checked before any content is decrypted.
pub fn read_entry(master_password: &str, entry_id: &str, secret_answer: &str) -> BoxResult<String> {
    let vault = authenticate(master_password)?;
    let entry = &vault.content[entry_index(&vault, entry_id)?];
    verify_secret_answer(entry, master_password, secret_answer)?;
    decrypt_contents(master_password, &entry.metadata)
}

// ---------- update ----------

/// Requires: session + master password + secret answer.
/// Pass None to keep a field as it is.
pub fn update_entry(
    master_password: &str,
    entry_id: &str,
    secret_answer: &str,
    new_title: Option<&str>,
    new_body: Option<&str>,
) -> BoxResult<()> {
    if new_title.is_none() && new_body.is_none() {
        return Err("Nothing to update".into());
    }

    let mut vault = authenticate(master_password)?;
    let index = entry_index(&vault, entry_id)?;

    verify_secret_answer(&vault.content[index], master_password, secret_answer)?;

    // Validate everything before changing anything
    let title = match new_title {
        Some(t) => {
            let t = t.trim();
            if t.is_empty() {
                return Err("Title cannot be empty".into());
            }
            Some(t.to_string())
        }
        None => None,
    };
    if let Some(body) = new_body {
        if body.is_empty() {
            return Err("Entry content cannot be empty".into());
        }
    }

    let entry = &mut vault.content[index];
    if let Some(t) = title {
        entry.title = t;
    }
    if let Some(body) = new_body {
        // encrypt_contents uses a fresh salt and nonce, so old ciphertext is never reused
        entry.metadata = encrypt_contents(master_password.to_string(), body.to_string())?;
    }

    save_vault(vault)
}
