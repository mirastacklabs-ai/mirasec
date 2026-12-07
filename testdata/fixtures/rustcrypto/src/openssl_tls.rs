use openssl::ec::{EcGroup, EcKey};
use openssl::nid::Nid;
use openssl::pkey::PKey;
use openssl::rsa::Rsa;
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};

pub fn server() -> Result<(), openssl::error::ErrorStack> {
    let mut b = SslAcceptor::mozilla_intermediate(SslMethod::tls())?; // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
    b.set_private_key_file("key.pem", SslFiletype::PEM)?; // mirasec:expect PRIVATE-KEY
    b.set_certificate_chain_file("chain.pem")?; // mirasec:expect X.509
    let rsa = Rsa::generate(2048)?; // mirasec:expect RSA
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?; // mirasec:expect X9_62_PRIME256V1
    let ec = EcKey::generate(&group)?; // mirasec:expect EC
    let pk = PKey::from_rsa(rsa)?; // mirasec:expect RSA
    let _ = (ec, pk);
    Ok(())
}
