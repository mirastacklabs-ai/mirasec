<?php

final class KeysTest
{
    public function testKeys(): void
    {
        $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_RSA]); // mirasec:expect RSA scope=test
        $alg = 'RS256'; // mirasec:expect RS256 scope=test
    }
}
