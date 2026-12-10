#!/usr/bin/env bash
# openssl genrsa 2048   <- a comment is not a site
set -eu

openssl genrsa -out ca.key 4096 # mirasec:expect RSA
[ -f srv.key ] || openssl genrsa -aes256 -out srv.key 2048 # mirasec:expect RSA
openssl gendsa -out dsa.key dsa.params # mirasec:expect DSA
openssl dsaparam -out dsa.params 2048 # mirasec:expect DSA
openssl dsaparam -genkey -out dsa2.key dsa.params # mirasec:expect DSA
openssl dhparam -out dh.pem 2048 # mirasec:expect DH
openssl ecparam -genkey -noout -out ec.key # mirasec:expect EC
openssl ecparam -name prime256v1 -genkey -noout -out p256.key # mirasec:expect EC,prime256v1
openssl ecparam -name secp384r1 -genkey | openssl ec -out p384.key # mirasec:expect EC,secp384r1
openssl ecparam -name secp521r1 -out params.pem # mirasec:expect secp521r1
openssl rsautl -sign -inkey ca.key -in msg -out msg.sig # mirasec:expect RSA

# the command can be a variable
"$OPENSSL" genrsa -out v1.key 2048 # mirasec:expect RSA
$OPENSSL genrsa -out v2.key 2048 # mirasec:expect RSA
${OPENSSL} dhparam -out v3.pem 2048 # mirasec:expect DH
"${OPENSSL}" ecparam -genkey -out v4.key # mirasec:expect EC
/usr/bin/openssl genrsa -out v5.key 2048 # mirasec:expect RSA

# genpkey with a literal algorithm
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out a.key # mirasec:expect RSA
openssl genpkey -algorithm RSA-PSS -out b.key # mirasec:expect RSA-PSS
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out c.key # mirasec:expect EC
openssl genpkey -algorithm ED25519 -out d.key # mirasec:expect ED25519
openssl genpkey -algorithm x25519 -out e.key # mirasec:expect x25519
openssl genpkey -algorithm DH -out f.key # mirasec:expect DH
openssl genpkey -algorithm "SM2" -out g.key # mirasec:expect SM2

# req generating a key, or signing a certificate with a key
openssl req -x509 -newkey rsa:4096 -nodes -keyout k.key -out k.pem -subj /CN=x # mirasec:expect RSA
openssl req -new -newkey ec:ec-params.pem -nodes -keyout k2.key -out k2.csr # mirasec:expect EC
openssl req -x509 -newkey ed25519 -nodes -keyout k3.key -out k3.pem # mirasec:expect ed25519
openssl req -x509 -new -nodes -key ca.key -out ca.pem # mirasec:expect PRIVATE-KEY
openssl req -key ca.key -x509 -new -out ca2.pem # mirasec:expect PRIVATE-KEY
openssl x509 -in ca.csr -signkey ca.key -out self.pem # mirasec:expect PRIVATE-KEY

# heuristic: the key's algorithm is not visible (an ML-DSA key is over-reported as vulnerable)
openssl pkeyutl -sign -inkey ca.key -in msg -out msg.sig # mirasec:expect PUBLIC-KEY heuristic
openssl pkeyutl -derive -inkey a.key -peerkey b.pem -out secret # mirasec:expect PUBLIC-KEY heuristic
openssl pkeyutl -verify -pubin -inkey ca.pub -in msg -sigfile msg.sig # mirasec:expect PUBLIC-KEY heuristic
openssl dgst -sha256 -sign ca.key -out msg.sig msg # mirasec:expect PRIVATE-KEY heuristic

# ssh-keygen
ssh-keygen -t rsa -b 4096 -f id_rsa # mirasec:expect RSA
ssh-keygen -q -t ed25519 -f id_ed -C ci # mirasec:expect Ed25519
ssh-keygen -N '' -t ecdsa -b 256 -f id_ec # mirasec:expect ECDSA
ssh-keygen -t dsa -f id_dsa # mirasec:expect DSA
ssh-keygen -N '' -f id_default # mirasec:expect PUBLIC-KEY heuristic

# not sites
openssl req -new -key ca.key -out ca.csr
openssl x509 -req -in ca.csr -CA ca.pem -CAkey ca.key -CAcreateserial -out leaf.pem
openssl x509 -in leaf.pem -noout -subject
openssl pkcs8 -topk8 -in ca.key -out ca.p8 -nocrypt
openssl ecparam -list_curves
openssl ecparam -in ec.key -text -noout
openssl dhparam -in dh.pem -check -noout
openssl dhparam -in dh.pem -text
openssl dsaparam -in dsa.params -text
openssl genpkey -algorithm "${alg}" -out var.key
openssl genpkey -algorithm ML-DSA-65 -out pqc.key
openssl sha256 -r artifact.tar
openssl dgst -sha256 artifact.tar
openssl rand -hex 16
ssh-keygen -R example.org
ssh-keygen -l -f id_rsa.pub
ssh-keygen -y -f id_rsa
ssh-keygen -p -N 'newpass' -f id_rsa
ssh-keygen -p -f id_rsa -N ''
# ssh-keygen -t rsa -b 4096 -f commented
# openssl genrsa -out commented.key 2048
    # openssl req -x509 -newkey rsa:2048 -out commented.pem
echo "run openssl_wrapper genrsa later"
