// EDUCATIONAL SAMPLE: the fixed twin of the legacy-cipher example.
// qerckhoff-target: QK009
// Fix: AES has a 128-bit block size and is the standard choice.
#include <openssl/evp.h>

int start_encrypt(EVP_CIPHER_CTX *ctx, const unsigned char *key,
                  const unsigned char *iv)
{
    return EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
}
