mod entries;
mod generate;
mod hasher;
mod login;
mod sessions;
mod structs;

use std::error::Error;

use clap::{Parser, Subcommand};

use entries::{create_entry, NewEntry};
use login::{login, prompt, prompt_password, save_login};
use sessions::{create_session, require_session};
use structs::{Vault, SECRET_QUESTIONS};

type BoxResult<T> = Result<T, Box<dyn Error>>;

#[derive(Debug, Parser)]
#[command(name = "pgen")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a vault for a new account
    CreateVault {
        #[arg(short, long)]
        name: String,
        #[arg(short, long)]
        email: String,
        #[arg(short, long)]
        password: String,
    },
    /// Log in (or sign up) and start a session
    StartVault,
    /// Add a new entry to the logged-in vault
    Write,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::CreateVault { name, email, password } => create_vault(name, email, password),
        Commands::StartVault => start_vault(),
        Commands::Write => write_entry(),
    };

    if let Err(e) = result {
        println!("{e}");
        std::process::exit(1);
    }
}

fn create_vault(name: String, email: String, password: String) -> BoxResult<()> {
    let vault = Vault::new(name, email, password)?;
    save_login(vault)?;
    println!("Created vault");
    Ok(())
}

fn start_vault() -> BoxResult<()> {
    if sessions::active_session()?.is_some() {
        println!("Already logged in. Session is still active.");
        return Ok(());
    }
    let vault = login()?;
    create_session(&vault)?;
    println!("Session active for 30 minutes.");
    Ok(())
}

/// Command handler: checks the session first, then collects input, then calls the entry logic
fn write_entry() -> BoxResult<()> {
    // Not logged in? Stop before asking for anything else.
    require_session()?;

    let master_password = prompt_password("Master password: ")?;
    let title = prompt("Entry title: ")?;

    println!("Choose a secret question:");
    for (i, q) in SECRET_QUESTIONS.iter().enumerate() {
        println!("  {}. {q}", i + 1);
    }
    let choice: usize = prompt("Question number (1, 2 or 3): ")?
        .parse()
        .map_err(|_| "Please enter 1, 2 or 3")?;
    if !(1..=SECRET_QUESTIONS.len()).contains(&choice) {
        return Err("Please enter 1, 2 or 3".into());
    }

    let secret_answer = prompt("Answer to that question: ")?;
    let body = prompt("Entry content: ")?;

    let id = create_entry(
        &master_password,
        NewEntry {
            title,
            body,
            question_index: choice - 1,
            secret_answer,
        },
    )?;

    println!("Entry saved (id {id})");
    Ok(())
}
