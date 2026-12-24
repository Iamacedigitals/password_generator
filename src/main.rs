mod hasher; mod structs; mod generate; mod login; mod sessions;
use login::{save_login, validate_session_by_id};
use generate::{generate_password};
use structs::{Vault};
use clap::{Parser, Subcommand};
use hasher::encrypt_contents;
use std::{process::ExitCode, thread::current};
use sessions::{require_session};


// to be continued .. lets first work on the cli

#[derive(Debug, Parser)]
struct PswdGen{
    #[command(subcommand)]
    functions: Commands
}

#[derive(Debug, Subcommand)]
enum Commands{
    CreateVault {
        #[arg(short, long)]
        name: String,
        #[arg(short, long)]
        email:String,
        #[arg(short, long)]
        password: String,
        
    },
    StartVault, 
    Entry {
        #[arg(short, long)]
        password: String,

        #[command(subcommand)]
        subcommands: CrudOps 
    }   
}

#[derive(Debug, Subcommand)]
enum CrudOps{
    Read{
        #[arg(short, long)]
        password:String,
    }, 
    Write{
        #[arg(short, long)]
        password:String, // this opens the file or a window for editing the contents
    }, 
    Delete{
        #[arg(short, long)]
        password: String
    }, // should require adding the secret question and answer
    Update{
        #[arg(short, long)]
        password:String
    },  
    Upload{
        #[arg(short, long)]
        password: String
    }, 
    List{password: String}
}


fn main(){
    
    let cli = PswdGen::parse();
    let result = match cli.functions{
        // implement vault creation, password validations and text_storage
        // text is stored in a json file format where te=
        Commands::CreateVault{
            name, 
            email, 
            password
        } =>{

            let my_vault = Vault::new(name,email,password).unwrap();// fill up this stuff with the data from the encryption
            let id = my_vault.vault_profile.vault_id.clone();
            save_login(my_vault).unwrap();
            println!("Created vault");
            ExitCode::SUCCESS
        },
        Commands::StartVault=>{
            
            if let Err(e) = Vault::start_vault(){

                println!("{e}");
                std::process::exit(1); 
            };
            ExitCode:: SUCCESS
        }, 
        Commands::Entry{password, subcommands} => {
            // uses sessions to derive the vault id here

            let current_session = require_session().unwrap();
            let vault = validate_session_by_id(current_session.vault_id.clone(), password.as_ref()).unwrap().ok_or("Wrong master_password");
            
            // mathching the related commands for the extra crud operations
            match subcommands{
                CrudOps::Read{password} => {
                    // Sensitive -- Breach in confidentiality
                    // cant read the contents without the correct password
                    //will required the program to list the current content titles to aid the user just after password has been confirmed
                    // to read the file the user must input the password again and wait for something like a confirmation email to be able to access contents
                    // cant read if the contents are non existent
                    // only then can the user view the content 
                    ExitCode::SUCCESS
                },
                CrudOps::Delete { password } => {
                    // Extremely Sensitive
                    // cannot delete any entries for exactly 24 hrs after writing or updating
                    // Permanently deletes the data from the data either remotely online or on device.. which is why ther will be some confirmation
                    // do you wnat to delete it only on this device or both online (Best to us the offline for any backups incase they need to retrieve important information)
                    ExitCode::SUCCESS
                },
                CrudOps::List { password } => {
                    // Fairly sensitive
                    // user simply enters the password and this helps to list out the content's titles in the vault as clickable menus that can be navigated with the arrow keys nothing more. 
                    // to view the user can click enter on each one to try to view it. this redirects the user to go through the read workflow i.e password and confirmation emails and all
                    ExitCode::SUCCESS
                },
                CrudOps::Update { password } => {
                    // Extremely Sensitive - affects data integrity 
                    // re-edit already saved content with a fresh nonce 
                    // confimation of both password and typing a word
                    ExitCode::SUCCESS
                } ,
                CrudOps::Upload { password } => {
                    // Sensitive -- Could input SQL injections and other data harmful issues, can affect data integrity and confidetiality
                    // Helps the user to upload items to the cloud in this case our supabase data server. this block helps the user to upload simply by adding the title and the password of what they want to upload. some validations will be needed and required for confirmation 
                    ExitCode::SUCCESS
                },
                CrudOps::Write { password } => {
                    // Sensitive
                    // User enters fresh data into the database
                    ExitCode::SUCCESS
                },

            }

          }
    };
}



            /*creating a new vault gives us a struct with some properties... these properties include   
            vault profile, meta data and content;

            vault profile contains the user data and saves login information for further authentication. 
            It includes: Name, Email, vault id() Unique id not exactly the primary key. the Email is the primary key instead of letting the user guess their own usernames. 
            users can set their own custo user names later

            meta data includes the encryption data. 
            it includes the nonce bytes, cipher text and salt, 
            this is what will be used for the user authenication later on. its type is Encryption_Data

            content.. this contains the content and the information that is actuall being encrypted and its related meta data
            
            */