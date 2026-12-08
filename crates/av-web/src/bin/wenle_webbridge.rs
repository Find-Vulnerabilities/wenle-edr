//! Native-messaging host for the Wenle browser extension.
//!
//! Chrome and Edge frame native messages as a 32-bit little-endian length
//! followed by that many bytes of UTF-8 JSON. Only framed JSON ever goes to
//! stdout; diagnostics go to stderr, because a stray `println!` corrupts the
//! protocol and the browser closes the port.

use std::io::{self, Read, Write};

use av_web::{assess, decide, AuthorityTrust, PageFeatures};
use serde::Deserialize;
use serde_json::json;

#[derive(Debug, Deserialize)]
struct Request {
    features: PageFeatures,
    #[serde(default)]
    authority: Option<AuthorityTrust>,
}

fn read_message() -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    match io::stdin().read_exact(&mut length) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error),
    }
    let length = u32::from_le_bytes(length) as usize;
    // Native messaging's own limit is 1 MiB from the browser to the host. A
    // little headroom is fine; a huge length is a corrupt frame, not a page.
    if length > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "native message is larger than 4 MiB",
        ));
    }
    let mut payload = vec![0u8; length];
    io::stdin().read_exact(&mut payload)?;
    Ok(Some(payload))
}

fn write_message(value: &serde_json::Value) -> io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "response is larger than 4 MiB",
        ));
    }
    let mut stdout = io::stdout().lock();
    stdout.write_all(&(bytes.len() as u32).to_le_bytes())?;
    stdout.write_all(&bytes)?;
    stdout.flush()
}

/// Local diagnostic only. It records why a page crossed the band, never the
/// page's inline source, form values or cookies.
fn log_assessment(features: &PageFeatures, assessment: &av_web::Assessment) {
    let line = json!({
        "url": features.url,
        "verdict": assessment.verdict,
        "score": assessment.score,
        "script_score": assessment.script_score,
        "reasons": assessment.reasons,
        "counts": {
            "scripts": features.scripts.len(),
            "script_chars": features.scripts.iter().map(String::len).sum::<usize>(),
            "iframes": features.iframes.len(),
            "hidden_iframes": features.hidden_iframes,
            "hidden_cross_origin": features.hidden_cross_origin,
            "eval_atob": features.eval_atob,
            "document_write_unescape": features.document_write_unescape,
            "raw_ip": features.raw_ip_connections,
            "network_raw_ip": features.network_raw_ip,
            "network_reserved_ip": features.network_reserved_ip,
            "network_raw_urls": features.network_raw_urls,
            "websocket_connections": features.websocket_connections,
            "clipboard_reads": features.clipboard_reads,
            "crypto": features.crypto_mining,
            "miner_runtime": features.miner_runtime,
            "miner_hosts": features.miner_hosts,
            "auto_download": features.auto_download,
            "downloads": features.downloads.len(),
            "popups": features.popup_count,
            "redirects": features.redirects,
        }
    });
    let path = r"C:\Users\Public\wenle-webguard\bridge.log";
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        use std::io::Write as _;
        let _ = writeln!(file, "{line}");
    }
}

fn main() {
    loop {
        let payload = match read_message() {
            Ok(Some(payload)) => payload,
            Ok(None) => break,
            Err(error) => {
                eprintln!("wenle-webbridge: read failed: {error}");
                break;
            }
        };
        let response = match serde_json::from_slice::<Request>(&payload) {
            Ok(request) => {
                let assessment = assess(&request.features);
                log_assessment(&request.features, &assessment);
                let decision = decide(&assessment, request.authority.as_ref());
                let mut value = serde_json::to_value(&assessment)
                    .unwrap_or_else(|error| json!({ "error": error.to_string() }));
                if let Some(object) = value.as_object_mut() {
                    object.insert("decision".to_string(), json!(decision));
                }
                value
            }
            Err(error) => json!({ "error": format!("invalid request: {error}") }),
        };
        if let Err(error) = write_message(&response) {
            eprintln!("wenle-webbridge: write failed: {error}");
            break;
        }
    }
}
