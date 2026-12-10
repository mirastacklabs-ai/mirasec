<?php

$ctx = stream_context_create(['ssl' => [
    'ecdh_curve' => 'prime256v1', // mirasec:expect TLS-KEX-CLASSICAL,PRIME256V1
]]);
$old = stream_context_create(['ssl' => [
    'ecdh_curve' => 'secp224r1', // mirasec:expect TLS-KEX-CLASSICAL,EC
]]);
