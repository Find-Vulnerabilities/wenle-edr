//! Manual smoke test for the TPM/Windows Hello authorization key.
//!
//! Run from an interactive desktop session:
//!     cargo run -p av-auth --example probe

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("hello_bound_before={}", av_auth::hello_bound());
    let public = av_auth::ensure_key()?;
    println!("hello_bound_after={}", av_auth::hello_bound());
    println!("public_key={public}");
    let message = b"wenle-auth-probe";
    let signature = av_auth::sign(message)?;
    println!("signature_bytes={}", signature.len());
    println!("verified={}", av_auth::verify(&public, message, &signature));
    Ok(())
}
