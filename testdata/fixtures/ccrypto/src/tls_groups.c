#include <openssl/ssl.h>

#define DEFAULT_GROUPS "X25519:prime256v1" // mirasec:expect TLS-KEX-CLASSICAL

struct cfg { const char *groups; };

void configure(SSL_CTX *a, SSL_CTX *b, SSL_CTX *c, struct cfg *cfg)
{
    SSL_CTX *own = SSL_CTX_new(TLS_method());
    SSL_CTX_set1_groups_list(a, "P-256:P-384"); // mirasec:expect TLS-KEX-CLASSICAL
    SSL_CTX_set1_groups_list(b, "X25519MLKEM768:X25519"); // mirasec:safe TLS-KEX-HYBRID-MLKEM
    SSL_CTX_set1_groups_list(c, cfg->groups); // mirasec:expect TLS-KEX-CONFIGURABLE
    (void)own;
}
