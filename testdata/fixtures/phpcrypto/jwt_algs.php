<?php

class Algs
{
    public static $supported = [
        'RS256' => ['openssl', 'SHA256'], // mirasec:expect RS256
        'PS384' => ['openssl', 'SHA384'], // mirasec:expect PS384
        'ES256K' => ['openssl', 'SHA256'], // mirasec:expect ES256K
        'HS256' => ['hash_hmac', 'SHA256'],
        'EdDSA' => ['sodium_crypto', 'EdDSA'], // mirasec:expect EdDSA
    ];

    public const CURVES = [
        'P-256' => '1.2.840.10045.3.1.7', // mirasec:expect P-256
        'secp256k1' => '1.3.132.0.10', // mirasec:expect SECP256K1
        'P-521' => '1.3.132.0.35', // mirasec:expect P-521
    ];

    public const SSH = ['nistp384' => 1]; // mirasec:expect P-384
    public const OLD = ['secp224r1', 'x']; // mirasec:expect EC
    public const OLD2 = ['prime192v1']; // mirasec:expect EC
    public const OKP = ['Ed25519' => true]; // mirasec:expect Ed25519
    public const KX = ['X25519', 'HS512']; // mirasec:expect X25519

    public function expected(string $alg): ?int
    {
        return match ($alg) {
            'ES256', 'ES256K' => 64, // mirasec:expect ES256,ES256K
            default => null,
        };
    }

    public function kind(string $kty): string
    {
        // 'RS256' in a comment is not a site
        switch ($kty) {
            case 'RSA':
                return 'rsa';
            case 'EC':
                return 'ec';
        }
        return str_starts_with($kty, 'RS') ? 'rs' : 'none';
    }
}
