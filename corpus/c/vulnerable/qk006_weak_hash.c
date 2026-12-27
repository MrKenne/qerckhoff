// EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
// qerckhoff-target: QK006
// Problem: MD5 is broken; two different inputs can share one digest.
#include <openssl/evp.h>

int start_digest(EVP_MD_CTX *ctx)
{
    return EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
}
