#!/usr/bin/env bash
# openssl genrsa 2048   <- a comment is not a site
set -eu

openssl genrsa -out ca.key 4096 # mirasec:expect RSA
[ -f srv.key ] || openssl genrsa -aes256 -out srv.key 2048 # mirasec:expect RSA
openssl gendsa -out dsa.key dsa.params # mirasec:expect DSA
openssl dsaparam -out dsa.params 2048 # mirasec:expect DSA
openssl dhparam -out dh.pem 2048 # mirasec:expect DH
openssl ecparam -genkey -noout -out ec.key # mirasec:expect EC
openssl ecparam -name prime256v1 -genkey -noout -out p256.key # mirasec:expect EC,prime256v1
openssl ecparam -name secp384r1 -genkey | openssl ec -out p384.key # mirasec:expect EC,secp384r1
openssl rsautl -sign -inkey ca.key -in msg -out msg.sig # mirasec:expect RSA

# genpkey with a literal algorithm
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out a.key # mirasec:expect RSA
openssl genpkey -algorithm RSA-PSS -out b.key # mirasec:expect RSA-PSS
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out c.key # mirasec:expect EC
openssl genpkey -algorithm ED25519 -out d.key # mirasec:expect ED25519
openssl genpkey -algorithm x25519 -out e.key # mirasec:expect x25519
openssl genpkey -algorithm DH -out f.key # mirasec:expect DH
openssl genpkey -algorithm "SM2" -out g.key # mirasec:expect SM2

# req generating a key
openssl req -x509 -newkey rsa:4096 -nodes -keyout k.key -out k.pem -subj /CN=x # mirasec:expect RSA
openssl req -new -newkey ec:ec-params.pem -nodes -keyout k2.key -out k2.csr # mirasec:expect EC
openssl req -x509 -newkey ed25519 -nodes -keyout k3.key -out k3.pem # mirasec:expect ed25519

# pkeyutl operations
openssl pkeyutl -sign -inkey ca.key -in msg -out msg.sig # mirasec:expect PRIVATE-KEY
openssl pkeyutl -derive -inkey a.key -peerkey b.pem -out secret # mirasec:expect PRIVATE-KEY
openssl pkeyutl -verify -pubin -inkey ca.pub -in msg -sigfile msg.sig # mirasec:expect PUBLIC-KEY

# not sites
openssl req -new -key ca.key -out ca.csr
openssl req -x509 -new -nodes -key ca.key -out ca.pem
openssl x509 -req -in ca.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem
openssl pkcs8 -topk8 -in ca.key -out ca.p8 -nocrypt
openssl genpkey -algorithm "${alg}" -out var.key
openssl genpkey -algorithm ML-DSA-65 -out pqc.key
openssl sha256 -r artifact.tar
openssl rand -hex 16
ssh-keygen -t rsa -b 4096 -f id_rsa
echo "run openssl_wrapper genrsa later"
