#include <stdlib.h>
#include <stdint.h>
#include "hmac.h"
#include <string.h>
#include "../SHA-256/src/sha-256.h"
#include <stdio.h>

#define IPAD_BRICK 0x36
#define OPAD_BRICK 0x5C

typedef int (*hash_function)(const uint8_t *msg, size_t msg_len, uint8_t *dgst);
typedef struct hash_data
{
    hash_function hash_f;
    size_t blk_size;
    size_t dgst_len;
} Hash;

/**
 * This contains the supported algoritms.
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
 * @param brick the specific bits sequence for this pad (example: IPAD_BRICK, OPAD_BRICK...)
 *
 */
static uint8_t *get_pad(size_t blk_size, uint8_t brick)
{
    uint8_t *pad = malloc(blk_size);

    if (!pad)
        return NULL;

    memset(pad, brick, blk_size);

    return pad;
}

/**
 * @brief Hash routine for inner hash and outer hash
 *
 * @param alg Algorithm name enum
 * @param K_1 the edited key
 * @param msg The message
 * @param msg_len The Message size
 * @param pad_brick the type of padding
 */
static uint8_t *hash_routine(Algorithm alg, const uint8_t *K_1, const uint8_t *msg, size_t msg_len, uint8_t pad_brick)
{
    size_t blk_size = Hashes[alg].blk_size;

    uint8_t *pad = get_pad(blk_size, pad_brick);

    if (!pad)
        return NULL;

    uint8_t dgst = malloc(Hashes[alg].dgst_len);

    if (!dgst)
    {
        free(pad);
        return NULL;
    }

    if (Hashes[alg].hash_f(msg, msg_len, dgst))
    {
        free(pad);
        free(dgst);
        return NULL;
    }

    free(pad);
    return dgst;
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
int hmac(Algorithm alg, const uint8_t *key, const size_t key_len, const uint8_t *msg, const size_t msg_len, uint8_t *dgst)
{
    hash_function hash_f = Hashes[alg].hash_f;
    size_t blk_size = Hashes[alg].blk_size;
    size_t dgst_len = Hashes[alg].dgst_len;

    uint8_t *K_1 = get_K_1(alg, key, key_len);

    if (!K_1)
        return -1;

    /**
     * Inner Hash:
     *
     * hash((K1 XOR ipad) || msg)
     */

    uint8_t *inn_hash = hash_routine(alg, K_1, msg, msg_len, IPAD_BRICK);

    if (!inn_hash)
    {
        free(K_1);
        return -1;
    }

    /**
     * Outer Hash:
     *
     * hash((K1 XOR opad) || inner_hash)
     */
    uint8_t *out_hash = hash_routine(alg, K_1, inn_hash, msg_len, OPAD_BRICK);

    if (!out_hash)
    {
        free(K_1);
        free(inn_hash);
        return -1;
    }

    free(K_1);
    free(inn_hash);
    free(out_hash);

    return 0;
}
