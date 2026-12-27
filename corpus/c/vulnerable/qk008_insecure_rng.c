// EDUCATIONAL SAMPLE: deliberately weak code, never use it in real projects.
// qerckhoff-target: QK008
// Problem: rand() is a simple generator; its output can be predicted.
#include <stdlib.h>

void make_key(unsigned char *key, int length)
{
    for (int i = 0; i < length; i++) {
        key[i] = rand() % 256;
    }
}
