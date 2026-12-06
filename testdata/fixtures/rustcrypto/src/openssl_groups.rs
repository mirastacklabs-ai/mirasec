use openssl::ssl::{SslConnector, SslMethod};

pub fn client() -> Result<(), openssl::error::ErrorStack> {
    let mut ctx = SslConnector::builder(SslMethod::tls())?;
    ctx.set_groups_list("X25519MLKEM768:X25519:P-256")?; // mirasec:safe TLS-KEX-HYBRID-MLKEM
    Ok(())
}

pub fn legacy() -> Result<(), openssl::error::ErrorStack> {
    let mut ctx = SslConnector::builder(SslMethod::tls())?;
    ctx.set_groups_list("X25519:P-256")?; // mirasec:expect TLS-KEX-CLASSICAL
    Ok(())
}
