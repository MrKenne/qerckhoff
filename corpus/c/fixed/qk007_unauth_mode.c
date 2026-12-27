// EDUCATIONAL SAMPLE: the fixed twin of the unauthenticated-mode example.
// qerckhoff-target: QK007
// Fix: GCM encrypts and detects changes (the tag is checked when decrypting).
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                  const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
