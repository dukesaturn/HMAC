#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "src/hmac.h"
#include "./SHA-256/src/sha-256.h"

int main(int argc, char **argv)
{
    if (argc < 3)
    {
        fprintf(stderr, "Invalid arguments: hmac <key> <message>\n");
        return 1;
    }

    const char *key = argv[1];
    const char *msg = argv[2];

    uint8_t signature[DGST_IN_BYTES] = {0};
    char digest_str[DGST_LENGTH] = {0};

    if (hmac(SHA256, (uint8_t *)key, strlen(key), (uint8_t *)msg, strlen(msg), signature))
    {
        fprintf(stderr, "Error with hmac\n");
        return 1;
    }

    digestToString(signature, digest_str);
    printf("%s\n", digest_str);

    return 0;
}