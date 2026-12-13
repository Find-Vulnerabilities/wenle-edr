//! Windows Hello/TPM authorization for stopping the protected service.

use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, Context as _, Result};
use ring::rand::{SecureRandom, SystemRandom};
use av_ipc::{Client, Incoming, Reply, Request, PIPE_NAME};
use av_service::pipe::PipeConnection;

use crate::cli::{AuthCommand, Globals};
use crate::commands::Context;
use crate::exit::Exit;

const PUBLIC_KEY: &str = "stop-pubkey.hex";
const AUTHORIZATION: &str = "stop.authorization";
const UNINSTALL_AUTHORIZATION: &str = "uninstall.authorization";
const AUTHORIZATION_TTL_SECS: u64 = 120;

pub fn run(command: &AuthCommand, _globals: &Globals, context: &Context) -> Result<Exit> {
    match command {
        AuthCommand::Setup => setup(context),
        AuthCommand::Stop => stop(context),
        AuthCommand::Status => status(context),
        AuthCommand::Apply { file } => apply(context, file),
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

pub(crate) fn write_stop_authorization(context: &Context) -> Result<std::path::PathBuf> {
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
    Ok(path)
}

pub(crate) fn write_uninstall_authorization(context: &Context) -> Result<std::path::PathBuf> {
    let mut challenge = [0u8; 32];
    SystemRandom::new()
        .fill(&mut challenge)
        .map_err(|_| anyhow::anyhow!("the system random generator failed"))?;
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
        .saturating_add(AUTHORIZATION_TTL_SECS);
    let message = av_service::stop_auth::uninstall_message(&challenge, expires);
    let signature = av_auth::sign(&message).map_err(|error| anyhow::anyhow!("{error}"))?;
    if signature.len() != 64 {
        return Err(anyhow::anyhow!(
            "the TPM returned a {} byte signature",
            signature.len()
        ));
    }
    let path = context.paths.data_dir.join(UNINSTALL_AUTHORIZATION);
    std::fs::create_dir_all(&context.paths.data_dir)
        .with_context(|| format!("creating {}", context.paths.data_dir.display()))?;
    let body = format!(
        "challenge={}\nexpires={}\nsignature={}\n",
        hex(&challenge),
        expires,
        hex(&signature)
    );
    std::fs::write(&path, body).with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

fn stop(context: &Context) -> Result<Exit> {
    let path = write_stop_authorization(context)?;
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

fn apply(context: &Context, file: &std::path::Path) -> Result<Exit> {
    let text = std::fs::read_to_string(file)
        .with_context(|| format!("reading {}", file.display()))?;
    let config: av_core::AvConfig =
        toml::from_str(&text).with_context(|| format!("parsing {}", file.display()))?;

    let base_digest =
        av_service::config_auth::digest(&context.config).map_err(|error| anyhow!("{error}"))?;
    let config_json = serde_json::to_vec(&config).context("serializing the configuration")?;
    let mut nonce_bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut nonce_bytes)
        .map_err(|_| anyhow!("the system random generator failed"))?;
    let nonce = hex(&nonce_bytes);
    let expires = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
        .saturating_add(AUTHORIZATION_TTL_SECS);
    let signed = av_service::config_auth::message(&base_digest, &nonce, expires, &config_json);
    let signature = av_auth::sign(&signed).map_err(|error| anyhow!("{error}"))?;

    let connection = PipeConnection::connect_to(PIPE_NAME)
        .map_err(|error| anyhow!("connecting to the service: {error}"))?;
    let mut client = Client::new(connection);
    let id = client
        .send(Request::ConfigSetSigned {
            config: Box::new(config),
            base_digest,
            nonce,
            expires,
            signature: hex(&signature),
        })
        .map_err(|error| anyhow!("sending the signed configuration: {error}"))?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        for incoming in client
            .recv()
            .map_err(|error| anyhow!("reading the service reply: {error}"))?
        {
            if let Incoming::Reply { id: got, reply } = incoming {
                if got != id {
                    continue;
                }
                return match reply {
                    Reply::Config(report) => {
                        if let Some(error) = &report.load_error {
                            Err(anyhow!("{error}"))
                        } else {
                            println!("  configuration applied");
                            Ok(Exit::Clean)
                        }
                    }
                    Reply::Refused { reason } => Err(anyhow!("{reason}")),
                    other => Err(anyhow!(
                        "the service answered with a {} reply",
                        other.kind().as_str()
                    )),
                };
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(anyhow!("the service did not reply in 15s"));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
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
