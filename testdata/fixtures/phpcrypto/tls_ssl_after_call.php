<?php

// the second argument's ssl key belongs to another call, not to the stream context
register(stream_context_create(['http' => ['method' => 'GET']]), ['ssl' => ['verify_peer' => true]]);
register(stream_context_create(array('http' => array())), array('ssl' => array('verify_peer' => true)));
