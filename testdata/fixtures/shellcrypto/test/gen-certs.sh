#!/bin/sh
openssl genrsa -out test.key 2048 # mirasec:expect RSA scope=test
openssl ecparam -name prime256v1 -genkey -noout -out ec.key # mirasec:expect EC,prime256v1 scope=test
