/*
 * Upstream reference/attribution for the CMS recipient configuration below:
 * OpenSSL 4.1.1 apps/cms.c, Copyright 2008-2026 The OpenSSL Project Authors.
 * The upstream code is licensed under Apache-2.0. See LICENSES/OpenSSL-Apache-2.0.txt.
 * This ARL-specific test adapter adapts the API sequence for an in-memory FFI;
 * it is not an upstream OpenSSL file. No upstream library is distributed here.
 */
/*
 * Research-only in-process FFI for the separately locked OpenSSL 4.1.1 build.
 * No algorithm implementation; uses official EVP, PKCS8, X509, CMS and BIO
 * APIs. CMS KEM config follows OpenSSL apps/cms.c (standard API options).
 * Python enforces fixed P3 DER grammar before decrypt. No production key API.
 */
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/cms.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>
#include <openssl/params.h>
#include <openssl/core_names.h>
#include <openssl/provider.h>
#include <openssl/buffer.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

#ifdef _WIN32
#define ARL_EXPORT __declspec(dllexport)
#else
#define ARL_EXPORT __attribute__((visibility("default")))
#endif
#define LIMIT ((size_t)12 * 1024 * 1024)
#define PROPS "provider=default"

typedef struct { OSSL_LIB_CTX *ctx; OSSL_PROVIDER *provider; } lab;
static int setup(lab *l) {
    memset(l, 0, sizeof(*l));
    ERR_clear_error();
    if (!OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, NULL)) return 0;
    l->ctx = OSSL_LIB_CTX_new();
    if (l->ctx == NULL) return 0;
    l->provider = OSSL_PROVIDER_load(l->ctx, "default");
    return l->provider != NULL;
}
static void finish(lab *l) {
    OSSL_PROVIDER_unload(l->provider);
    OSSL_LIB_CTX_free(l->ctx);
    ERR_clear_error();
}
static const char *algorithm(int alg) {
    if (alg == 1) return "ML-DSA-65";
    if (alg == 2) return "ML-KEM-768";
    return NULL;
}
static size_t pk_size(int alg) {
    return alg == 1 ? 1952 : alg == 2 ? 1184 : 0;
}
static int valid_ctx(const unsigned char *ctx, size_t n) {
    return (n == 13 && !memcmp(ctx, "ARL.release.1", n))
        || (n == 14 && !memcmp(ctx, "ARL.envelope.1", n))
        || (n == 11 && !memcmp(ctx, "ARL.trust.1", n));
}
static EVP_PKEY *parse_private(lab *l, int alg, const unsigned char *der, size_t der_len) {
    if (algorithm(alg) == NULL || der == NULL || der_len == 0 || der_len > 16384)
        return NULL;
    const unsigned char *p = der;
    PKCS8_PRIV_KEY_INFO *p8 = d2i_PKCS8_PRIV_KEY_INFO(NULL, &p, (long)der_len);
    EVP_PKEY *key = NULL;
    if (p8 != NULL && p == der + der_len) {
        key = EVP_PKCS82PKEY_ex(p8, l->ctx, PROPS);
        if (key != NULL && !EVP_PKEY_is_a(key, algorithm(alg))) {
            EVP_PKEY_free(key);
            key = NULL;
        }
    }
    PKCS8_PRIV_KEY_INFO_free(p8);
    return key;
}
static EVP_PKEY *parse_public(lab *l, int alg, const unsigned char *raw, size_t n) {
    if (!raw || algorithm(alg) == NULL || n != pk_size(alg)) return NULL;
    return EVP_PKEY_new_raw_public_key_ex(l->ctx, algorithm(alg), PROPS, raw, n);
}
ARL_EXPORT const char *arl_lab_version(void) {
    return OpenSSL_version(OPENSSL_VERSION);
}
ARL_EXPORT int arl_lab_generate(int alg, unsigned char *private_der, size_t private_capacity,
                  size_t *private_len, unsigned char *raw, size_t raw_len) {
    int ok = 0, n = 0;
    lab l;
    EVP_PKEY_CTX *ctx = NULL;
    EVP_PKEY *key = NULL;
    PKCS8_PRIV_KEY_INFO *p8 = NULL;
    unsigned char *p = private_der;
    if (private_len == NULL || private_der == NULL || raw == NULL) return 0;
    *private_len = 0;
    if (!algorithm(alg) || raw_len != pk_size(alg) || private_capacity > 16384) return 0;
    if (!setup(&l)) goto done;
    ctx = EVP_PKEY_CTX_new_from_name(l.ctx, algorithm(alg), PROPS);
    if (!ctx || EVP_PKEY_keygen_init(ctx) != 1 || EVP_PKEY_generate(ctx, &key) != 1) goto done;
    if (EVP_PKEY_get_raw_public_key(key, raw, &raw_len) != 1 || raw_len != pk_size(alg)) goto done;
    p8 = EVP_PKEY2PKCS8(key);
    if (!p8 || (n = i2d_PKCS8_PRIV_KEY_INFO(p8, NULL)) <= 0 || (size_t)n > private_capacity) goto done;
    if (i2d_PKCS8_PRIV_KEY_INFO(p8, &p) != n) goto done;
    *private_len = (size_t)n;
    ok = 1;
done:
    if (!ok) OPENSSL_cleanse(private_der, private_capacity);
    PKCS8_PRIV_KEY_INFO_free(p8);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    finish(&l);
    return ok;
}
ARL_EXPORT int arl_lab_sign(const unsigned char *key_der, size_t key_len,
                const unsigned char *msg, size_t msg_len,
                const unsigned char *ctx, size_t ctx_len,
                unsigned char *sig, size_t sig_capacity) {
    if (!key_der || !msg || !ctx || !sig || msg_len > LIMIT ||
        sig_capacity != 3309 || !valid_ctx(ctx, ctx_len)) return 0;
    lab l;
    int ok = 0;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *m = NULL;
    size_t size = sig_capacity;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctx_len),
        OSSL_PARAM_construct_end()
    };
    if (!setup(&l)) goto done;
    key = parse_private(&l, 1, key_der, key_len);
    m = EVP_MD_CTX_new();
    if (key && m && EVP_DigestSignInit_ex(m, NULL, NULL, l.ctx, PROPS, key, params) == 1 &&
        EVP_DigestSign(m, sig, &size, msg, msg_len) == 1 && size == 3309)
        ok = 1;
done:
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(key);
    finish(&l);
    return ok;
}
ARL_EXPORT int arl_lab_verify(const unsigned char *raw, size_t raw_len,
                const unsigned char *sig, size_t sig_len,
                const unsigned char *msg, size_t msg_len,
                const unsigned char *ctx, size_t ctx_len) {
    if (!raw || !sig || !msg || !ctx || msg_len > LIMIT || sig_len != 3309 ||
        raw_len != 1952 || !valid_ctx(ctx, ctx_len)) return 0;
    lab l;
    int ok = 0;
    EVP_PKEY *key = NULL;
    EVP_MD_CTX *m = NULL;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)ctx, ctx_len),
        OSSL_PARAM_construct_end()
    };
    if (!setup(&l)) goto done;
    key = parse_public(&l, 1, raw, raw_len);
    m = EVP_MD_CTX_new();
    if (key && m && EVP_DigestVerifyInit_ex(m, NULL, NULL, l.ctx, PROPS, key, params) == 1)
        ok = EVP_DigestVerify(m, sig, sig_len, msg, msg_len) == 1;
done:
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(key);
    finish(&l);
    return ok;
}
/* Local transient X509 key transport with exact SKI, not a signed certificate
 * and never accepted as a trust anchor. All identity authorization is outside CMS. */
static X509 *recipient_cert(lab *l, EVP_PKEY *key, const unsigned char *recipient) {
    unsigned char raw[1184], digest[32];
    size_t n = sizeof(raw);
    unsigned int dlen = 0;
    EVP_MD *sha = EVP_MD_fetch(l->ctx, "SHA256", PROPS);
    X509 *cert = NULL;
    ASN1_OCTET_STRING *ski = NULL;
    if (!sha || !key || !recipient || EVP_PKEY_get_raw_public_key(key, raw, &n) != 1 ||
        n != sizeof(raw) || EVP_Digest(raw, n, digest, &dlen, sha, NULL) != 1 ||
        dlen != 32 || CRYPTO_memcmp(digest, recipient, 32) != 0)
        goto done;
    cert = X509_new_ex(l->ctx, PROPS);
    ski = ASN1_OCTET_STRING_new();
    if (!cert || !ski || X509_set_version(cert, 2) != 1 ||
        X509_set_pubkey(cert, key) != 1 || ASN1_OCTET_STRING_set(ski, recipient, 32) != 1 ||
        X509_add1_ext_i2d(cert, NID_subject_key_identifier, ski, 0, X509V3_ADD_DEFAULT) != 1) {
        X509_free(cert);
        cert = NULL;
    }
done:
    ASN1_OCTET_STRING_free(ski);
    EVP_MD_free(sha);
    return cert;
}
ARL_EXPORT int arl_lab_protect(const unsigned char *raw, size_t raw_len,
                   const unsigned char *msg, size_t msg_len, const unsigned char *recipient,
                   unsigned char *der, size_t capacity, size_t *der_len) {
    if (!raw || !msg || !recipient || !der || !der_len || raw_len != 1184 ||
        msg_len > LIMIT || capacity > LIMIT) return 0;
    *der_len = 0;
    lab l;
    int ok = 0, n;
    unsigned int flags = CMS_BINARY | CMS_PARTIAL | CMS_USE_KEYID;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    EVP_CIPHER *cipher = NULL, *wrap = NULL;
    CMS_ContentInfo *cms = NULL;
    BIO *input = NULL;
    ASN1_OBJECT *kdf_obj = NULL;
    unsigned char *p = der;
    if (!setup(&l)) goto done;
    key = parse_public(&l, 2, raw, raw_len);
    cert = recipient_cert(&l, key, recipient);
    cipher = EVP_CIPHER_fetch(l.ctx, "AES-256-GCM", PROPS);
    wrap = EVP_CIPHER_fetch(l.ctx, "AES-256-WRAP", PROPS);
    input = BIO_new_mem_buf(msg, (int)msg_len);
    if (!cert || !cipher || !wrap || !input) goto done;

    cms = CMS_encrypt_ex(NULL, input, cipher, flags, l.ctx, PROPS);
    if (!cms) goto done;
    CMS_RecipientInfo *ri = CMS_add1_recipient_cert(cms, cert, flags | CMS_KEY_PARAM);
    if (!ri || CMS_RecipientInfo_type(ri) != CMS_RECIPINFO_KEM) goto done;
    EVP_PKEY_CTX *pctx = CMS_RecipientInfo_get0_pkey_ctx(ri);
    if (!pctx) goto done;
    int res = EVP_PKEY_CTX_ctrl(pctx, -1, -1, EVP_PKEY_CTRL_CIPHER, EVP_CIPHER_get_nid(cipher), cipher);
    if (res <= 0 && res != -2) goto done;
    EVP_CIPHER_CTX *wctx = CMS_RecipientInfo_kemri_get0_ctx(ri);
    if (!wctx || EVP_EncryptInit_ex(wctx, wrap, NULL, NULL, NULL) != 1) goto done;
    X509_ALGOR *kdf = CMS_RecipientInfo_kemri_get0_kdf_alg(ri);
    kdf_obj = OBJ_txt2obj("1.2.840.113549.1.9.16.3.28", 1);
    if (!kdf || !kdf_obj || X509_ALGOR_set0(kdf, kdf_obj, V_ASN1_UNDEF, NULL) != 1) goto done;
    kdf_obj = NULL;  /* X509_ALGOR now owns the ASN1_OBJECT. */
    if (!CMS_final(cms, input, NULL, flags)) goto done;
    n = i2d_CMS_ContentInfo(cms, NULL);
    if (n <= 0 || (size_t)n > capacity || i2d_CMS_ContentInfo(cms, &p) != n) goto done;
    *der_len = (size_t)n;
    ok = 1;
done:
    ASN1_OBJECT_free(kdf_obj);
    CMS_ContentInfo_free(cms);
    BIO_free(input);
    EVP_CIPHER_free(wrap);
    EVP_CIPHER_free(cipher);
    X509_free(cert);
    EVP_PKEY_free(key);
    finish(&l);
    return ok;
}
ARL_EXPORT int arl_lab_unprotect(const unsigned char *key_der, size_t key_len,
                   const unsigned char *der, size_t der_len, const unsigned char *recipient,
                   unsigned char *plaintext, size_t capacity, size_t *plaintext_len) {
    if (!key_der || !der || !recipient || !plaintext || !plaintext_len ||
        der_len == 0 || der_len > LIMIT || capacity > LIMIT) return 0;
    *plaintext_len = 0;
    lab l;
    int ok = 0;
    EVP_PKEY *key = NULL;
    X509 *cert = NULL;
    CMS_ContentInfo *cms = NULL;
    BIO *buffer = NULL;
    BUF_MEM *mem = NULL;
    const unsigned char *p = der;
    if (!setup(&l)) goto done;
    key = parse_private(&l, 2, key_der, key_len);
    cert = recipient_cert(&l, key, recipient);
    cms = CMS_ContentInfo_new_ex(l.ctx, PROPS);
    buffer = BIO_new(BIO_s_mem());
    if (!key || !cert || !cms || !buffer) goto done;
    if (!d2i_CMS_ContentInfo(&cms, &p, (long)der_len) || p != der + der_len) goto done;
    /* CMS may write into this private buffer during authentication. It is NEVER
     * read by the caller until CMS_decrypt returns 1. */
    if (CMS_decrypt(cms, key, cert, NULL, buffer, CMS_BINARY) != 1) goto done;
    if (BIO_get_mem_ptr(buffer, &mem) <= 0 || !mem || mem->length > capacity) goto done;
    if (mem->length) memcpy(plaintext, mem->data, mem->length);
    *plaintext_len = mem->length;
    ok = 1;
done:
    if (buffer && BIO_get_mem_ptr(buffer, &mem) > 0 && mem && mem->data)
        OPENSSL_cleanse(mem->data, mem->length);
    if (!ok) OPENSSL_cleanse(plaintext, capacity);
    BIO_free(buffer);
    CMS_ContentInfo_free(cms);
    X509_free(cert);
    EVP_PKEY_free(key);
    finish(&l);
    return ok;
}
