// EDUCATIONAL SAMPLE: the fixed twin of the ECB example.
// qerckhoff-target: QK001
// Fix: an authenticated mode with a fresh IV for every message.
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                  const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
