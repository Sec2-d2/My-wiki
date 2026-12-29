#![forbid(unsafe_code)]

//! Secure CLI utility to bootstrap the first administrator account.
//! Reads password from stdin so secrets never appear in process arguments or shell history.

use std::io::{self, BufRead};

use oplot_wiki::auth::password::hash_password;
use oplot_wiki::domain::types::{Role, Username};
use oplot_wiki::storage_pg::PgStorage;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    let args: Vec<String> = std::env::args().collect();
    let username_raw = flag_value(&args, "--username")
        .ok_or("usage: create-admin --username <name> --email <email> (password via stdin)")?;
    let email = flag_value(&args, "--email")
        .ok_or("usage: create-admin --username <name> --email <email> (password via stdin)")?;

    let mut password = String::new();
    io::stdin().lock().read_line(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);

    let database_url = std::env::var("DATABASE_URL")?;
    let pg = PgStorage::connect(&database_url).await?;
    pg.run_migrations().await?;

    let username = Username::parse(&username_raw)?;
    let password_hash = hash_password(password)?;
    let user_id = pg
        .create_user(&username, &email, &password_hash, Role::Admin)
        .await?;

    println!("Created admin user '{}' (id={})", username.as_str(), user_id.0);
    Ok(())
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}
