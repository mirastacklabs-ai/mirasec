<?php

$ctx = stream_context_create(['http' => ['method' => 'GET'], 'ssl' => ['verify_peer' => true]]); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
