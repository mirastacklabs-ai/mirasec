<?php

use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\EC;
use phpseclib3\Crypt\PublicKeyLoader;

// openssl_sign($data, $sig, $key) in a comment is not a site

function make_keys(): array
{
    $rsa = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_RSA, // mirasec:expect RSA
        'private_key_bits' => 3072,
    ]);
    $ec = openssl_pkey_new([
        'private_key_type' => OPENSSL_KEYTYPE_EC, // mirasec:expect EC
        'curve_name' => 'prime256v1', // mirasec:expect PRIME256V1
    ]);
    $dsa = openssl_pkey_new(array('private_key_type' => OPENSSL_KEYTYPE_DSA)); // mirasec:expect DSA
    $dh = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_DH]); // mirasec:expect DH
    return [$rsa, $ec, $dsa, $dh];
}

function sign_and_verify(string $data, $priv, $pub): bool
{
    openssl_sign($data, $sig, $priv, OPENSSL_ALGO_SHA256); // mirasec:expect PRIVATE-KEY
    return openssl_verify($data, $sig, $pub, OPENSSL_ALGO_SHA256) === 1; // mirasec:expect PUBLIC-KEY
}

function envelope($pub, $priv, string $data): string
{
    openssl_public_encrypt($data, $enc, $pub); // mirasec:expect RSA
    openssl_private_decrypt($enc, $out, $priv); // mirasec:expect RSA
    return $out;
}

function load_material(string $pem, string $certPem): array
{
    $priv = openssl_pkey_get_private($pem); // mirasec:expect PRIVATE-KEY
    $pub = openssl_pkey_get_public($pem); // mirasec:expect PUBLIC-KEY
    $cert = openssl_x509_read($certPem); // mirasec:expect X.509
    $csr = openssl_csr_new(['commonName' => 'a'], $priv); // mirasec:expect X.509
    openssl_pkey_export($priv, $out); // mirasec:expect PRIVATE-KEY
    $shared = openssl_dh_compute_key($pem, $priv); // mirasec:expect DH
    $derived = openssl_pkey_derive($pub, $priv);
    # openssl_sign($data, $sig, $priv) in a hash comment is not a site
    #[SensitiveParameter] $again = openssl_pkey_get_private($pem); // mirasec:expect PRIVATE-KEY
    $bits = openssl_pkey_get_details($priv)['bits'];
    return [$pub, $cert, $csr, $shared, $bits];
}

function is_openssl_key(OpenSSLAsymmetricKey $key, $cert): bool
{
    return $key instanceof OpenSSLAsymmetricKey || $cert instanceof OpenSSLCertificate;
}

function sodium_keys(): array
{
    $kp = sodium_crypto_sign_keypair(); // mirasec:expect Ed25519
    $sig = sodium_crypto_sign_detached('m', $kp); // mirasec:expect Ed25519
    $box = sodium_crypto_box_keypair(); // mirasec:expect X25519
    $kx = sodium_crypto_kx_client_session_keys($box, $box); // mirasec:expect X25519
    $rist = sodium_crypto_scalarmult_ristretto255($kx, $box);
    $mult = sodium_crypto_scalarmult($kx, $box); // mirasec:expect X25519
    $has = function_exists('sodium_crypto_sign_verify_detached');
    $sym = sodium_crypto_secretbox('m', 'n', 'k');
    return [$sig, $kx, $has, $sym];
}

function phpseclib_keys(string $pem): array
{
    $key = RSA::createKey(2048); // mirasec:expect RSA
    $ec = EC::createKey('secp384r1'); // mirasec:expect EC,SECP384R1
    $loaded = PublicKeyLoader::load($pem); // mirasec:expect PRIVATE-KEY
    $pubOnly = PublicKeyLoader::loadPublicKey($pem); // mirasec:expect PUBLIC-KEY
    $pss = $key->withPadding(RSA::SIGNATURE_PSS); // mirasec:expect RSA-PSS
    $oaep = $key->withPadding(RSA::ENCRYPTION_OAEP); // mirasec:expect RSA-OAEP
    return [$ec, $loaded, $pss, $oaep];
}

function dynamic_loader(string $ns, string $pem)
{
    $publicKeyLoader = $ns . '\\Crypt\\PublicKeyLoader';
    $pub = $publicKeyLoader::loadPublicKey($pem); // mirasec:expect PUBLIC-KEY heuristic
    return $publicKeyLoader::load($pem) ?: $pub; // mirasec:expect PRIVATE-KEY heuristic
}
