#include <stdio.h>
#include <string.h>
#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>

#define REQUIRE(condition) do { if (!(condition)) { \
    fprintf(stderr, "OpenSSL regression failed at line %d\n", __LINE__); \
    ERR_print_errors_fp(stderr); return 0; } } while (0)

static int encrypt(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                   const unsigned char *key, const unsigned char *iv,
                   const unsigned char *aad, int empty, unsigned char *tag)
{
    unsigned char ciphertext[64];
    int written;
    REQUIRE(EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL));
    REQUIRE(EVP_EncryptUpdate(ctx, NULL, &written, aad, 4));
    if (empty)
        REQUIRE(EVP_EncryptUpdate(ctx, NULL, &written, aad, 0));
    REQUIRE(EVP_EncryptUpdate(ctx, ciphertext, &written,
                             (const unsigned char *)"message", 7));
    REQUIRE(EVP_EncryptFinal_ex(ctx, ciphertext + written, &written));
    REQUIRE(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag));
    return 1;
}

static int siv_regressions(void)
{
    unsigned char key[16] = {0}, iv[12] = {0};
    unsigned char reference[16], fragmented[16], reused[16], fresh[16];
    const unsigned char aad[] = "data";
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, "AES-128-GCM-SIV", NULL);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    REQUIRE(cipher != NULL && ctx != NULL);
    REQUIRE(EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL));
    REQUIRE(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL));
    REQUIRE(!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 11, NULL));
    ERR_clear_error();
    REQUIRE(!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 13, NULL));
    ERR_clear_error();
    REQUIRE(encrypt(ctx, cipher, key, iv, aad, 0, reference));
    REQUIRE(encrypt(ctx, cipher, key, iv, aad, 1, fragmented));
    REQUIRE(memcmp(reference, fragmented, sizeof(reference)) == 0);
    key[0] = 1;
    iv[0] = 2;
    REQUIRE(encrypt(ctx, cipher, key, iv, aad, 0, reused));
    EVP_CIPHER_CTX_free(ctx);
    ctx = EVP_CIPHER_CTX_new();
    REQUIRE(ctx != NULL);
    REQUIRE(encrypt(ctx, cipher, key, iv, aad, 0, fresh));
    REQUIRE(memcmp(reused, fresh, sizeof(reused)) == 0);
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    return 1;
}

static int ec_order_regression(void)
{
    EC_GROUP *group = EC_GROUP_new_by_curve_name(NID_X9_62_prime256v1);
    EC_POINT *generator;
    EC_KEY *key = EC_KEY_new();
    BIGNUM *order = BN_new();
    REQUIRE(group != NULL && key != NULL && order != NULL);
    generator = EC_POINT_dup(EC_GROUP_get0_generator(group), group);
    REQUIRE(generator != NULL && BN_one(order));
    REQUIRE(EC_GROUP_set_generator(group, generator, order, BN_value_one()));
    REQUIRE(EC_KEY_set_group(key, group));
    REQUIRE(!EC_KEY_generate_key(key));
    REQUIRE(ERR_GET_REASON(ERR_peek_last_error()) == EC_R_INVALID_GROUP_ORDER);
    ERR_clear_error();
    BN_free(order);
    EC_KEY_free(key);
    EC_POINT_free(generator);
    EC_GROUP_free(group);
    return 1;
}

int main(void)
{
    if (!siv_regressions() || !ec_order_regression())
        return 1;
    puts("OpenSSL AES-GCM-SIV and EC order regressions passed");
    return 0;
}
