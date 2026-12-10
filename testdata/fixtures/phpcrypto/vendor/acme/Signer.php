<?php

namespace Acme;

final class Signer
{
    public function sign(string $data, $key): string
    {
        openssl_sign($data, $sig, $key, OPENSSL_ALGO_SHA256); // mirasec:expect PRIVATE-KEY scope=vendored
        return $sig;
    }
}
