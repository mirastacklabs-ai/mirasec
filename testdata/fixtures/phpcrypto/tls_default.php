<?php

function server_context()
{
    return stream_context_create(['ssl' => ['verify_peer' => true]]); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
}
