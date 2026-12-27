// EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
// qerckhoff-target: QK001
// Problem: ECB encrypts equal blocks to equal output, so patterns show through.
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
}
