<?php

function harden($ctx)
{
    stream_context_set_option($ctx, 'ssl', 'verify_peer', true); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
}
