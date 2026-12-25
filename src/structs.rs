use aes_gcm::{
    aead::{consts::U12, generic_array::GenericArray}
};
use crate::{
    generate::{generate_id},
    hasher::{encrypt_contents},
    login::{login, prompt},
    sessions::{create_session, active_session},
};
use serde::{Deserialize, Serialize};
//struct App{}

const SECERET_QUESTIONS:[&str; 3] = ["What is the name of the town were you born in", "What is your mother's maiden name", "What is the name of your high school English Teacher"];

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Vault{
    pub vault_profile: Profile,
    // Encryption details as metadata
    pub metadata: Encryption_data,
    pub content: Vec<Content>,
}

impl Vault{
    pub fn new(
        name: String, 
        email: String, 
        master_password: String
    ) -> 
    Result<Self, Box<dyn std::error::Error>> {

    let metadata = encrypt_contents(master_password, "vault-verifier".to_string())?;

    Ok(Vault {
        vault_profile: Profile {
            name: name.clone(),
            email,              // can serve as recovery email
            vault_id: name.clone() + generate_id(16).as_str(),
        },
        metadata,
        content: Vec::new(),
        })
    }

    pub fn start_vault() -> Result<(), Box<dyn std::error::Error>> {

        if active_session()?.is_some() {
            println!("Already logged in. Session is still active.");
            return Ok(());
        }
        let vault = login()?;
        create_session(&vault)?;
        println!("Session active for 30 minutes.");
        Ok(())
    }
    pub fn add_content(&mut self, title:String, master_password: String) -> Result<(), Box<dyn std::error::Error>>  {
        self.content.push(Content::new_entry(title, master_password)?);
        Ok(())
    }
    pub fn list_contents(&self)-> Result<(), Box<dyn std::error::Error>>{ // have it be listed like a text menu like look
        // self.content.into_iter();
        Ok(())
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Content{
    pub id: String,
    pub title: String,
    pub metadata: Encryption_data,
    pub secret_question : Encryption_data, // will eventually need to be encrypted also the secret question will need to be encrypted. but with the same password all through. 
    pub secret_answer :Encryption_data,// process these thing later in the modules for authenticating the edits
}

impl Content{
    fn new_entry(title:String, master_password:String) -> Result<Self, Box<dyn std::error::Error>>{
        let message =  prompt("What do you want to store into the Vault")?;

        let metadata = encrypt_contents(master_password.clone(), message)?;

        println!("
Choose a secret question
1. What is the name of the town were you born in
2. What is your mother's maiden name
3. What is the name of your high school English Teacher
");
        let secret_question = 
        match prompt("Which one do you choose (1,2,3)")?.as_str() {
            "1" => SECERET_QUESTIONS[0].to_string(),
            "2" => SECERET_QUESTIONS[1].to_string(),
            "3" => SECERET_QUESTIONS[2].to_string(),
            _ => "Non Existent Option".to_string()
        }; 
        // if the thing is one it will map to the question 

        let secret_answer =  prompt("What is the answer to your question?")?;

        println!("You have now added a new entry");

        Ok(
            Content { 
                id: generate_id(16), 
                title, 
                metadata, 
                secret_question: encrypt_contents(master_password.clone(),secret_question)?, 
                secret_answer: encrypt_contents(master_password.clone(), secret_answer)? 
            })
    }// add new entry


}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Profile {
    pub name: String,
    pub email: String,
    pub vault_id: String
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Clone)]
pub struct Encryption_data{
    // implement getters and setters later
    pub nonce_bytes:GenericArray<u8, U12>, 
    pub cipher_text:Vec<u8>, 
    pub salt:[u8;16],
}
