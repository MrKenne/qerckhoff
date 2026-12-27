// EDUCATIONAL SAMPLE: the fixed twin of the insecure-RNG example.
// qerckhoff-target: QK008
// Fix: ask OpenSSL for random bytes from the operating system's generator.
#include <openssl/rand.h>

int make_key(unsigned char *key, int length)
{
    return RAND_bytes(key, length);
}
