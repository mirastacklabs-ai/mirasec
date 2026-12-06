use std::sync::Arc;

use rustls::ServerConfig;

pub fn server(provider: Arc<rustls::crypto::CryptoProvider>) {
    let _config = ServerConfig::builder(provider); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
}
