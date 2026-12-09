#include <openssl/ssl.h>

/* Negatives: a prototype and error strings are not group-list sites. */
int SSL_CTX_set1_groups_list(SSL_CTX *ctx, const char *list);
void tls_log(void) { LOG("SSL_CTX_set1_curves_list(\"%s\") failed", err); }

#define HYBRID_GROUPS "X25519MLKEM768:" /* mirasec:safe TLS-KEX-HYBRID-MLKEM */ \
                      "X25519:P-256"
#define HYBRID_ADJACENT "X25519MLKEM768:" "X25519" // mirasec:safe TLS-KEX-HYBRID-MLKEM

void tls_coverage(SSL_CTX *ctx, const char *f, unsigned short *ids, int n)
{
    const char *joined = "X25519MLKEM768:" // mirasec:safe TLS-KEX-HYBRID-MLKEM
                         "X25519:P-256";
    SSL_CTX_set1_group_ids(ctx, ids, n); // mirasec:expect TLS-KEX-CONFIGURABLE
    SSL_CTX_use_RSAPrivateKey_file(ctx, f, SSL_FILETYPE_PEM); // mirasec:expect RSA
    SSL_CTX_set1_sigalgs_list(ctx, "RSA+SHA256"); // mirasec:expect X.509
    gnutls_priority_init(&prio, "NORMAL:-GROUP-ALL:+GROUP-SECP256R1", &err); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(ctx, "mlkem768:secp256k1"); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    SSL_CTX_set1_groups_list(ctx, "P-256:" "brainpoolP256r1"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(ctx, "secp384r1:" // mirasec:expect TLS-KEX-CLASSICAL
                                  "brainpoolP512r1:P-224");
    SSL_CTX_set1_curves_list(ctx, "brainpoolP384r1"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(ctx, "secp256k1"); // mirasec:expect TLS-KEX-CLASSICAL
    /* R-lane-C residuals: spaced and nested first arguments classify like the plain form */
    SSL_CTX_set1_groups_list( ctx , "X25519"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_set1_groups_list((ssl), "P-256:secp384r1"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(s->ctx, "X25519:P-256"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(((SSL_CTX *)(h->c)), "P-256"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(((ssl)), "X25519MLKEM768:X25519"); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    SSL_CTX_set1_groups_list((SSL_CTX *) c, groups_cfg); // mirasec:expect TLS-KEX-CONFIGURABLE
    SSL_CTX_set1_groups_list(((ssl)), "X25519:" EXTRA); // mirasec:expect TLS-KEX-CONFIGURABLE
    SSL_set1_groups_list( ((SSL *)(c)) , cfg->groups); // mirasec:expect TLS-KEX-CONFIGURABLE
    SSL_CTX_set1_curves_list( (((x))) , get_curves(a, b)); // mirasec:expect TLS-KEX-CONFIGURABLE
}
