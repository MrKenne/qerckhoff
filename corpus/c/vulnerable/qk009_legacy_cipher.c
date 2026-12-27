// EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
// qerckhoff-target: QK009
// Problem: RC4 has a biased keystream and is broken.
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key)
{
    return EVP_EncryptInit_ex(ctx, EVP_rc4(), NULL, key, NULL);
}
