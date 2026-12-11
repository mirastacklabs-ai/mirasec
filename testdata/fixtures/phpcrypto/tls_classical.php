<?php

$ctx = stream_context_create([
    'ssl' => [
        'ecdh_curve' => 'X25519:prime256v1', // mirasec:expect TLS-KEX-CLASSICAL
        'local_cert' => '/etc/ssl/site.pem', // mirasec:expect X.509
        'local_pk' => '/etc/ssl/site.key', // mirasec:expect PRIVATE-KEY
    ],
]);
