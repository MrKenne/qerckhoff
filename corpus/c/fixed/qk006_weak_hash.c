// EDUCATIONAL SAMPLE: the fixed twin of the weak-hash example.
// qerckhoff-target: QK006
// Fix: SHA-256 instead of MD5.
#include <openssl/evp.h>

int start_digest(EVP_MD_CTX *ctx)
{
    return EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
}
