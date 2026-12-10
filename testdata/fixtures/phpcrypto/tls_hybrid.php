<?php

$ctx = stream_context_create(['ssl' => [
    'ecdh_curve' => 'X25519MLKEM768:X25519', // mirasec:safe TLS-KEX-HYBRID-MLKEM
]]);
