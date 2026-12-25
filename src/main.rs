mod entries;
mod generate;
mod hasher;
mod login;
mod sessions;
mod structs;

use std::error::Error;

use clap::{Parser, Subcommand};

use entries::{create_entry, get_secret_question, list_entries, read_entry, update_entry, NewEntry};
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
    /// List entry titles in the logged-in vault
    List,
    /// Show the content of one entry
    Read,
    /// Change the title or content of one entry
    Update,
}

fn main() {
    let cli = Cli::parse();

    let result = match cli.command {
        Commands::CreateVault { name, email, password } => create_vault(name, email, password),
        Commands::StartVault => start_vault(),
        Commands::Write => write_entry(),
        Commands::List => list_command(),
        Commands::Read => read_command(),
        Commands::Update => update_command(),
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

// ---------- shared input helpers ----------

/// Shows the titles and asks for a number. Needs only the session.
fn choose_entry() -> BoxResult<String> {
    let entries = list_entries()?;
    if entries.is_empty() {
        return Err("This vault has no entries yet".into());
    }
    for (i, (_, title)) in entries.iter().enumerate() {
        println!("  {}. {title}", i + 1);
    }
    let choice: usize = prompt("Choose an entry number: ")?
        .parse()
        .map_err(|_| "Please enter a number from the list")?;
    entries
        .get(choice.wrapping_sub(1))
        .map(|(id, _)| id.clone())
        .ok_or_else(|| "Please enter a number from the list".into())
}

// ---------- commands ----------

fn write_entry() -> BoxResult<()> {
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

fn list_command() -> BoxResult<()> {
    let entries = list_entries()?;
    if entries.is_empty() {
        println!("No entries yet.");
    }
    for (_, title) in entries {
        println!("  - {title}");
    }
    Ok(())
}

fn read_command() -> BoxResult<()> {
    require_session()?;
    let entry_id = choose_entry()?;

    let master_password = prompt_password("Master password: ")?;

    // The secret question must be answered before the content is shown
    let question = get_secret_question(&master_password, &entry_id)?;
    println!("Secret question: {question}");
    let secret_answer = prompt("Answer: ")?;

    let content = read_entry(&master_password, &entry_id, &secret_answer)?;

    println!("\n{content}\n");
    Ok(())
}

fn update_command() -> BoxResult<()> {
    require_session()?;
    let entry_id = choose_entry()?;

    let master_password = prompt_password("Master password: ")?;

    // Show the question first so the user knows what to answer
    let question = get_secret_question(&master_password, &entry_id)?;
    println!("Secret question: {question}");
    let secret_answer = prompt("Answer: ")?;

    println!("Leave a field empty to keep it as it is.");
    let new_title = prompt("New title: ")?;
    let new_body = prompt("New content: ")?;

    let title = (!new_title.is_empty()).then_some(new_title.as_str());
    let body = (!new_body.is_empty()).then_some(new_body.as_str());

    update_entry(&master_password, &entry_id, &secret_answer, title, body)?;
    println!("Entry updated");
    Ok(())
}
