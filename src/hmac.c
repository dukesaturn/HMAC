#include <stdlib.h>
#include <stdint.h>
#include "hmac.h"
#include <string.h>
#include "../SHA-256/src/sha-256.h"
#include <stdio.h>

/** In binary 0110110 */
#define IPAD_BRICK 0x36
/** In binary 1011100 */
#define OPAD_BRICK 0x5C

/**
 * @brief Function pointer to a generic hash function
 *
 * @param msg The message expressed in uint8_t
 * @param msg_size The length of the message
 * @param dgst The digest
 */
typedef int (*hash_function)(const uint8_t *msg, size_t msg_size, uint8_t *dgst);

/**
 * @brief A record that represents an algorithm.
 *
 * @param hash_f is the hashing function associated
 * @param blk_size the size of the processed block
 * @param dgst_len the size of the digest
 */
typedef struct hash_data
{
    hash_function hash_f;
    size_t blk_size;
    size_t dgst_len;
} Hash;

/**
 * @brief Array of Hash algorithms.
 *
 * This contains the supported algoritms.
 *
 * @note Every element is a Hash struct
 */
static const Hash Hashes[] = {
    {.hash_f = sha256,
     .blk_size = 64,
     .dgst_len = DGST_IN_BYTES}};

/**
 * @brief Get the K_1 Key.
 *
 * @note
 * ```
 * K' = K, if |K| = j bit
 * K' = K + padding with zeros, if |K| < j bit
 * K′ = H(K) + padding with zeros untile j bit, if ∣K∣ > j bit.
 * ```
 *
 * @return The pointer if everything it's ok, otherwise NULL
 */
static uint8_t *get_K_1(Algorithm alg, const uint8_t *K, const size_t key_len)
{
    const size_t blk_size = Hashes[alg].blk_size;
    const size_t dgst_len = Hashes[alg].dgst_len;
    uint8_t *K_1 = malloc(blk_size);

    if (!K_1)
        return NULL;

    memset(K_1, 0, blk_size);

    if (key_len <= blk_size)
        memcpy(K_1, K, key_len);
    else if (key_len > blk_size)
    {
        uint8_t *digest = malloc(dgst_len);
        if (!digest)
        {
            free(K_1);
            return NULL;
        }

        if (Hashes[alg].hash_f(K, key_len, digest))
        {
            free(K_1);
            free(digest);
            return NULL;
        }

        memcpy(K_1, digest, dgst_len);
        free(digest);
    }

    return K_1;
}

/**
 * @brief Get the pad value for the current hash function, with a specific brick
 *
 * @param blk_size The size of the block
 *
 */
static uint8_t *get_pad(size_t blk_size, uint8_t brick)
{
    uint8_t *pad = malloc(blk_size);

    if (!pad)
        return NULL;

    for (size_t i = 0; i < blk_size; i++)
        pad[i] = brick;
    

    return pad;
}

uint8_t *get_inner_hash(Algorithm alg, uint8_t *inner_hash)
{
    hash_function hash_f = Hashes[alg].hash_f;
    size_t blk_size = Hashes[alg].blk_size;
    size_t dgst_len = Hashes[alg].dgst_len;

    uint8_t *ipad = get_pad(blk_size, IPAD_BRICK);

    free(ipad);
}
/**
 * @brief Hmac algorithm
 *
 * @param alg Enum to choice the algorithm
 * @param key The secret key
 * @param key_ken The length of key
 * @param msg The message
 *
 * @return 0 if it's all ok, -1 if an error occurs
 *
 */

int hmac(Algorithm alg, const uint8_t *key, const size_t key_len, const uint8_t *msg)
{
    hash_function hash_f = Hashes[alg].hash_f;
    size_t blk_size = Hashes[alg].blk_size;
    size_t dgst_len = Hashes[alg].dgst_len;

    uint8_t *K_1 = get_K_1(alg, key, key_len);

    if (!K_1)
        return -1;

    uint8_t *inner_hash = NULL;

    free(K_1);

    return 0;
}
