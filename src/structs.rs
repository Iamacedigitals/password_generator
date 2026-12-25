use aes_gcm::aead::{consts::U12, generic_array::GenericArray};
use serde::{Deserialize, Serialize};

use crate::{generate::generate_id, hasher::encrypt_contents};

/// The questions a user can choose from for each entry. Stored as the index the user picked.
pub const SECRET_QUESTIONS: [&str; 3] = [
    "What is the name of the town you were born in?",
    "What is your mother's maiden name?",
    "What is the name of your high school English teacher?",
];

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Vault {
    pub vault_profile: Profile,
    // password check: decrypting this proves the master password is correct
    pub metadata: Encryption_data,
    pub content: Vec<Content>,
}

impl Vault {
    pub fn new(name: String, email: String, master_password: String) -> Result<Self, Box<dyn std::error::Error>> {
        let metadata = encrypt_contents(master_password, "vault-verifier".to_string())?;

        Ok(Vault {
            vault_profile: Profile {
                name,
                email,
                vault_id: generate_id(16),
            },
            metadata,
            content: Vec::new(),
        })
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Content {
    pub id: String,
    pub title: String,
    pub metadata: Encryption_data,      // the entry's content, encrypted
    pub secret_question: Encryption_data, // the chosen question, encrypted
    pub secret_answer: Encryption_data,   // the answer, encrypted
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Profile {
    pub name: String,
    pub email: String,
    pub vault_id: String,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Encryption_data {
    pub nonce_bytes: GenericArray<u8, U12>,
    pub cipher_text: Vec<u8>,
    pub salt: [u8; 16],
}
