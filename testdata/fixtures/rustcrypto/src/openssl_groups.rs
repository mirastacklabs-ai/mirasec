use openssl::ec::EcGroup;
use openssl::nid::Nid;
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

pub fn curves(name: Nid) -> Result<(), openssl::error::ErrorStack> {
    let _p384 = EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1)?; // mirasec:expect SECP384R1
    let _dyn = EcGroup::from_curve_name(name)?; // mirasec:expect EC
    let _k163 = EcGroup::from_curve_name(Nid::SECT163K1)?; // mirasec:expect SECT163K1
    let _p192 = EcGroup::from_curve_name(Nid::X9_62_PRIME192V1)?; // mirasec:expect X9_62_PRIME192V1
    let _raw = EcGroup::from_curve_name(Nid::from_raw(7))?; // mirasec:expect EC
    let _field = EcGroup::from_curve_name(self.nid)?; // mirasec:expect EC
    let _call = EcGroup::from_curve_name(curve.nid())?; // mirasec:expect EC
    let _unk = EcGroup::from_curve_name(Nid::SM2)?; // mirasec:expect EC
    let _const = EcGroup::from_curve_name(CURVE)?; // mirasec:expect EC
    let _assoc = EcGroup::from_curve_name(Self::NID)?; // mirasec:expect EC
    let _call = EcGroup::from_curve_name(f(a))?; // mirasec:expect EC
    let _deref = EcGroup::from_curve_name(*nid)?; // mirasec:expect EC
    let _refd = EcGroup::from_curve_name(&nid)?; // mirasec:expect EC
    let _index = EcGroup::from_curve_name(cfg.curves[0])?; // mirasec:expect EC
    let _match = EcGroup::from_curve_name(match bits { 256 => Nid::X9_62_PRIME256V1, _ => Nid::SECP384R1 })?; // mirasec:expect EC
    let _trail = EcGroup::from_curve_name(name,)?; // mirasec:expect EC
    Ok(())
}
