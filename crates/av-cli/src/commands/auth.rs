//! Windows Hello/TPM authorization for stopping the protected service.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context as _, Result};
use ring::rand::{SecureRandom, SystemRandom};

use crate::cli::{AuthCommand, Globals};
use crate::commands::Context;
use crate::exit::Exit;

const PUBLIC_KEY: &str = "stop-pubkey.hex";
const AUTHORIZATION: &str = "stop.authorization";
const AUTHORIZATION_TTL_SECS: u64 = 120;

pub fn run(command: &AuthCommand, _globals: &Globals, context: &Context) -> Result<Exit> {
    match command {
        AuthCommand::Setup => setup(context),
        AuthCommand::Stop => stop(context),
        AuthCommand::Status => status(context),
    }
}

fn setup(context: &Context) -> Result<Exit> {
    let public = av_auth::ensure_key().map_err(|error| anyhow::anyhow!("{error}"))?;
    std::fs::create_dir_all(&context.paths.data_dir)
        .with_context(|| format!("creating {}", context.paths.data_dir.display()))?;
    let path = context.paths.data_dir.join(PUBLIC_KEY);
    std::fs::write(&path, format!("{public}\n"))
        .with_context(|| format!("writing {}", path.display()))?;
    println!("  TPM/Hello key is ready");
    println!("  public key written to {}", path.display());
    Ok(Exit::Clean)
}

fn stop(context: &Context) -> Result<Exit> {
    let mut challenge = [0u8; 32];
    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| anyhow::anyhow!("the system random generator failed"))?;
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
        .saturating_add(AUTHORIZATION_TTL_SECS);

    let message = av_service::stop_auth::message(&challenge, expires);
    let signature = av_auth::sign(&message).map_err(|error| anyhow::anyhow!("{error}"))?;
    if signature.len() != 64 {
        return Err(anyhow::anyhow!(
            "the TPM returned a {} byte signature",
            signature.len()
        ));
    }

    let path = context.paths.data_dir.join(AUTHORIZATION);
    std::fs::create_dir_all(&context.paths.data_dir)
        .with_context(|| format!("creating {}", context.paths.data_dir.display()))?;
    let body = format!(
        "challenge={}\nexpires={}\nsignature={}\n",
        hex(&challenge),
        expires,
        hex(&signature)
    );
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;

    let outcome = av_service::install::stop().map_err(|error| anyhow::anyhow!("{error}"))?;
    println!("  signed STOP authorization written to {}", path.display());
    println!("  service stop: {outcome:?}");
    Ok(Exit::Clean)
}

fn status(context: &Context) -> Result<Exit> {
    let path = context.paths.data_dir.join(PUBLIC_KEY);
    match std::fs::read_to_string(&path) {
        Ok(public) => {
            println!("  public key: {}", public.trim());
            println!("  hello consent: {}", av_auth::hello_bound());
            Ok(Exit::Clean)
        }
        Err(_) => {
            println!("  no TPM/Hello authorization key is installed");
            println!("  run `wenle auth setup` as an administrator");
            Ok(Exit::Failure)
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
