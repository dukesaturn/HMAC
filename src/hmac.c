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
 * @brief Xor operations to uint8_t arrays
 *
 * @param src first operand
 * @param dest second operand
 * @param len the length of the array
 */
static void array_xor(uint8_t *src, uint8_t *dest, size_t len)
{
    size_t i = 0;
    while (i < len)
    {
        dest[i] = (src[i]) ^ (dest[i]);
        i++;
    }
}

/**
 * @brief Hash routine for inner hash and outer hash
 *
 * @param alg Algorithm name enum
 * @param K_1 the edited key
 * @param msg The message
 * @param msg_len The Message size
 * @param pad_brick the type of padding
 *
 * @return 0 if everything is ok, -1 if an error occurs
 */
static int hash_routine(Algorithm alg, const uint8_t *K_1, size_t key_len, const uint8_t *msg, size_t msg_len, uint8_t pad_brick, uint8_t *dgst)
{
    int ret_status = 0;

    size_t blk_size = Hashes[alg].blk_size;
    uint8_t *pad = get_pad(blk_size, pad_brick);

    if (!pad)
        return -1;

    uint8_t *value = malloc(blk_size + msg_len);
    memset(value, 0, blk_size + msg_len);

    if (!value)
    {
        free(pad);
        return -1;
    }

    /** Initialized to zeros */
    memset(value, 0, blk_size + msg_len);
    memcpy(value, K_1, key_len);

    array_xor(pad, value, blk_size);
    memcpy(value + blk_size, msg, msg_len);

    if (Hashes[alg].hash_f(value, msg_len + blk_size, dgst))
    {
        ret_status = -1;
    }

    free(pad);
    free(value);
    return ret_status;
}

/**
 * @brief Hmac algorithm
 *
 * @param alg Enum to choice the algorithm
 * @param key The secret key
 * @param key_ken The length of key
 * @param msg The message
 * @param dgst The output digest
 *
 * @return 0 if it's all ok, -1 if an error occurs
 *
 */
int hmac(Algorithm alg, const uint8_t *key, const size_t key_len, const uint8_t *msg, const size_t msg_len, uint8_t *dgst)
{
    uint8_t *K_1 = get_K_1(alg, key, key_len);
    const size_t dgst_len = Hashes[alg].dgst_len;
    int res_status = 0;

    if (!K_1)
        return -1;

    /**
     * Inner Hash:
     *
     * hash((K1 XOR ipad) || msg)
     */
    uint8_t *inner_hash = malloc(dgst_len);
    if (!inner_hash)
    {
        free(K_1);
        return -1;
    }

    if (hash_routine(alg, K_1, key_len, msg, msg_len, IPAD_BRICK, inner_hash))
    {
        free(inner_hash);
        free(K_1);
        return -1;
    }

    /**
     * Outer Hash:
     *
     * hash((K1 XOR opad) || inner_hash)
     */
    uint8_t *outer_hash = malloc(dgst_len);

    if (!outer_hash)
    {
        free(inner_hash);
        free(K_1);
        return -1;
    }

    if (hash_routine(alg, K_1, key_len, inner_hash, dgst_len, OPAD_BRICK, outer_hash)) 
        res_status = -1;
    else
        memcpy(dgst, outer_hash, dgst_len);

    free(K_1);
    free(inner_hash);
    free(outer_hash);
    return res_status;
}
