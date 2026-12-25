use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use argon2::Argon2;
use rand::{rngs::OsRng, RngCore};

use crate::structs::{Encryption_data, Vault};

/// Derives a 32-byte key from the password and salt using Argon2id (default parameters)
pub fn generate_key(password: &str, salt: &[u8]) -> Result<[u8; 32], argon2::Error> {
    let mut key = [0u8; 32];
    Argon2::default().hash_password_into(password.as_bytes(), salt, &mut key)?;
    Ok(key)
}

/// Encrypts one field. Every call uses a fresh random salt and nonce.
pub fn encrypt_contents(password: String, text: String) -> Result<Encryption_data, Box<dyn std::error::Error>> {
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let key = generate_key(&password, &salt).map_err(|e| e.to_string())?;

    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;

    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let cipher_text = cipher
        .encrypt(nonce, text.as_bytes())
        .map_err(|e| format!("encryption failed: {e}"))?;

    Ok(Encryption_data {
        nonce_bytes: *nonce,
        cipher_text,
        salt,
    })
}

/// Decrypts one field. Fails if the password is wrong or the data was altered.
pub fn decrypt_contents(password: &str, data: &Encryption_data) -> Result<String, Box<dyn std::error::Error>> {
    let key = generate_key(password, &data.salt).map_err(|e| e.to_string())?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let nonce = Nonce::from_slice(&data.nonce_bytes);

    let plain = cipher
        .decrypt(nonce, data.cipher_text.as_ref())
        .map_err(|_| "could not decrypt: wrong password or corrupted data")?;

    Ok(String::from_utf8(plain)?)
}

/// Returns true if the password decrypts the vault's password-check value
pub fn decrypt_blob(password: &str, vault: &Vault) -> Result<bool, String> {
    let key = generate_key(password, &vault.metadata.salt)
        .map_err(|e| format!("key derivation failed: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| format!("cipher initialization failed: {e}"))?;
    let nonce = Nonce::from_slice(&vault.metadata.nonce_bytes);

    Ok(cipher
        .decrypt(nonce, vault.metadata.cipher_text.as_ref())
        .is_ok())
}
