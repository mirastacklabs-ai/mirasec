<?php

$ctx = stream_context_create(['http' => ['header' => "Accept: a;b\r\n"], 'ssl' => ['verify_peer' => true]]); // mirasec:expect TLS-KEX-LIBRARY-DEFAULT
