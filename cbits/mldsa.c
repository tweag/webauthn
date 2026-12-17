#include <openssl/err.h>
#include <openssl/evp.h>

/* RFC 9964 uses pure ML-DSA with an empty context. Pass the original
 * WebAuthn message to the one-shot API with no external digest. */
int webauthn_mldsa_verify(const char *algorithm,
                          const unsigned char *key, size_t key_len,
                          const unsigned char *message, size_t message_len,
                          const unsigned char *signature, size_t signature_len)
{
    ERR_set_mark();
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, algorithm, NULL, key, key_len);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int result = -1;
    if (pkey && ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1)
        result = EVP_DigestVerify(ctx, signature, signature_len, message, message_len);
    EVP_MD_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ERR_pop_to_mark();
    return result;
}
