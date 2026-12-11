<?php

function curve($ctx)
{
    stream_context_set_option($ctx, 'ssl', 'ecdh_curve', 'secp384r1'); // mirasec:expect TLS-KEX-CLASSICAL,SECP384R1
}
