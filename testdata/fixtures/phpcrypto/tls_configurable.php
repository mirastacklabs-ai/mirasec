<?php

function client($ch, string $groups, array $cfg)
{
    curl_setopt($ch, CURLOPT_SSL_EC_CURVES, $groups); // mirasec:expect TLS-KEX-CONFIGURABLE
    return stream_context_create(['ssl' => ['ecdh_curve' => $cfg['curve']]]); // mirasec:expect TLS-KEX-CONFIGURABLE
}
