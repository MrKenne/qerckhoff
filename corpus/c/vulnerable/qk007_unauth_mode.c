// EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
// qerckhoff-target: QK007
// Problem: CTR hides the data but does not detect changes. Flipping a
// ciphertext bit flips the same plaintext bit, with no error.
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                  const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), NULL, key, iv);
}
