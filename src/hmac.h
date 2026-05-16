#ifndef HMAC
#define HMAC
#include <stdint.h>

typedef enum hash_algorithm_enum
{
    SHA256
} Algorithm;

int hmac(Algorithm alg, const uint8_t* key, const size_t key_len, const uint8_t* msg);


#endif