#include <stdint.h>
#include <string.h>

#include <generic/rte_pause.h>
#include <rte_crypto.h>
#include <rte_crypto_asym.h>
#include <rte_mbuf.h>
#include <rte_mbuf_core.h>

#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/e_os2.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/types.h>

#include <log.h>
#include <xxhash.h>

#include "protocol.h"
#include "provider.h"
#include "rsa.h"

#define VCPROV_RSA_ENC_DEC_MAX_NAME_SIZE 50   /* algorithm name */
#define VCPROV_RSA_ENC_DEC_PROPQUERY_SIZE 256 /* property query strings */
#define VCPROV_TLS_PREMASTER_LEN 48

static int dpdkprov_rsa_tls_extract_premaster(
    const dpdkprov_rsa_enc_dec_ctx *ctx, const unsigned char *decrypted,
    size_t decrypted_len, unsigned char *premaster) {
  int valid = 0;
  unsigned int expected =
      ctx->client_version != 0 ? ctx->client_version : ctx->alt_version;

  if (decrypted == NULL || premaster == NULL || decrypted_len == 0) {
    return 0;
  }

  if (decrypted_len == VCPROV_TLS_PREMASTER_LEN) {
    memcpy(premaster, decrypted, VCPROV_TLS_PREMASTER_LEN);
    valid = 1;
  } else if (decrypted_len > VCPROV_TLS_PREMASTER_LEN) {
    /* Some PMDs return a full-size decrypted block. Find PKCS#1 v1.5 layout. */
    for (size_t s = 0; s + 11 <= decrypted_len && !valid; s++) {
      size_t start = 0;
      if (decrypted[s] == 0x00 && s + 1 < decrypted_len && decrypted[s + 1] == 0x02) {
        start = s + 2;
      } else if (decrypted[s] == 0x02) {
        /* Some implementations trim the leading 0x00 byte. */
        start = s + 1;
      } else {
        continue;
      }

      if (start + 8 >= decrypted_len) {
        continue;
      }

      for (size_t i = start + 8; i < decrypted_len; i++) {
        if (decrypted[i] != 0x00) {
          continue;
        }
        if (i + 1 + VCPROV_TLS_PREMASTER_LEN <= decrypted_len) {
          memcpy(premaster, decrypted + i + 1, VCPROV_TLS_PREMASTER_LEN);
          valid = 1;
          break;
        }
      }
    }
  }

  if (!valid && decrypted_len >= VCPROV_TLS_PREMASTER_LEN) {
    const unsigned char *head = decrypted;
    const unsigned char *tail = decrypted + decrypted_len - VCPROV_TLS_PREMASTER_LEN;
    int head_ok = 0;
    int tail_ok = 0;

    if (expected == 0) {
      memcpy(premaster, head, VCPROV_TLS_PREMASTER_LEN);
      valid = 1;
    } else {
      unsigned int head_ver = ((unsigned int)head[0] << 8) | head[1];
      unsigned int tail_ver = ((unsigned int)tail[0] << 8) | tail[1];
      head_ok = (head_ver == expected);
      tail_ok = (tail_ver == expected);

      if (head_ok) {
        memcpy(premaster, head, VCPROV_TLS_PREMASTER_LEN);
        valid = 1;
      } else if (tail_ok) {
        memcpy(premaster, tail, VCPROV_TLS_PREMASTER_LEN);
        valid = 1;
      }
    }
  }

  if (valid && expected != 0) {
    unsigned int got = ((unsigned int)premaster[0] << 8) | premaster[1];
    if (got != expected) {
      valid = 0;
    }
  }

  if (!valid) {
    if (RAND_bytes(premaster, VCPROV_TLS_PREMASTER_LEN) != 1) {
      return 0;
    }
    if (ctx->client_version != 0) {
      premaster[0] = (unsigned char)((ctx->client_version >> 8) & 0xff);
      premaster[1] = (unsigned char)(ctx->client_version & 0xff);
    }
  }

  return 1;
}

static OSSL_ITEM dpdkprov_padding_item[] = {
    {RSA_PKCS1_PADDING, OSSL_PKEY_RSA_PAD_MODE_PKCSV15},
    {RSA_PKCS1_WITH_TLS_PADDING, OSSL_PKEY_RSA_PAD_MODE_PKCSV15},
    {RSA_NO_PADDING, OSSL_PKEY_RSA_PAD_MODE_NONE},
    {RSA_PKCS1_OAEP_PADDING,
     OSSL_PKEY_RSA_PAD_MODE_OAEP}, /* Correct spelling first */
    {RSA_PKCS1_OAEP_PADDING, "oeap"},
    {RSA_X931_PADDING, OSSL_PKEY_RSA_PAD_MODE_X931},
    {0, NULL}};

static OSSL_FUNC_asym_cipher_newctx_fn dpdkprov_rsa_enc_dec_newctx;
static OSSL_FUNC_asym_cipher_freectx_fn dpdkprov_rsa_enc_dec_freectx;
static OSSL_FUNC_asym_cipher_get_ctx_params_fn
    dpdkprov_rsa_enc_dec_get_ctx_params;
static OSSL_FUNC_asym_cipher_gettable_ctx_params_fn
    dpdkprov_rsa_enc_dec_gettable_ctx_params;
static OSSL_FUNC_asym_cipher_set_ctx_params_fn
    dpdkprov_rsa_enc_dec_set_ctx_params;
static OSSL_FUNC_asym_cipher_settable_ctx_params_fn
    dpdkprov_rsa_enc_dec_settable_ctx_params;
static OSSL_FUNC_asym_cipher_encrypt_init_fn dpdkprov_rsa_einit;
static OSSL_FUNC_asym_cipher_decrypt_init_fn dpdkprov_rsa_dinit;
static OSSL_FUNC_asym_cipher_encrypt_fn dpdkprov_rsa_encrypt;
static OSSL_FUNC_asym_cipher_decrypt_fn dpdkprov_rsa_decrypt;

static enum rte_crypto_auth_algorithm dpdkprov_rsa_auth_alg_from_md(
    const EVP_MD *md) {
  int mdnid;
  if (md == NULL)
    return RTE_CRYPTO_AUTH_NULL;
  mdnid = EVP_MD_get_type(md);
  switch (mdnid) {
  case NID_md5:
    return RTE_CRYPTO_AUTH_MD5;
  case NID_sha1:
    return RTE_CRYPTO_AUTH_SHA1;
  case NID_sha224:
    return RTE_CRYPTO_AUTH_SHA224;
  case NID_sha256:
    return RTE_CRYPTO_AUTH_SHA256;
  case NID_sha384:
    return RTE_CRYPTO_AUTH_SHA384;
  case NID_sha512:
    return RTE_CRYPTO_AUTH_SHA512;
  default:
    return RTE_CRYPTO_AUTH_NULL;
  }
}

static int dpdkprov_rsa_encdec_prepare_sess_cfg(dpdkprov_rsa_enc_dec_ctx *ctx) {
  switch (ctx->pad_mode) {
  case RSA_PKCS1_WITH_TLS_PADDING:
    /*
     * OpenSSL passes TLS-specific padding mode for RSA key exchange decrypt.
     * Use raw RSA decrypt and handle PKCS#1/TLS premaster extraction in
     * frontend to avoid PMD-dependent output formatting.
     */
    ctx->session_data.pad_type = RTE_CRYPTO_RSA_PADDING_NONE;
    ctx->session_data.hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.mgf1_hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.pss_saltlen = 0;
    return 1;
  case RSA_PKCS1_PADDING:
    ctx->session_data.pad_type = RTE_CRYPTO_RSA_PADDING_PKCS1_5;
    ctx->session_data.hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.mgf1_hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.pss_saltlen = 0;
    return 1;
  case RSA_NO_PADDING:
    ctx->session_data.pad_type = RTE_CRYPTO_RSA_PADDING_NONE;
    ctx->session_data.hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.mgf1_hash_alg = RTE_CRYPTO_AUTH_NULL;
    ctx->session_data.pss_saltlen = 0;
    return 1;
  case RSA_PKCS1_OAEP_PADDING:
    ctx->session_data.pad_type = RTE_CRYPTO_RSA_PADDING_OAEP;
    ctx->session_data.hash_alg = dpdkprov_rsa_auth_alg_from_md(ctx->oaep_md);
    if (ctx->session_data.hash_alg == RTE_CRYPTO_AUTH_NULL)
      return 0;
    ctx->session_data.mgf1_hash_alg =
        dpdkprov_rsa_auth_alg_from_md(ctx->mgf1_md != NULL ? ctx->mgf1_md
                                                           : ctx->oaep_md);
    if (ctx->session_data.mgf1_hash_alg == RTE_CRYPTO_AUTH_NULL)
      ctx->session_data.mgf1_hash_alg = ctx->session_data.hash_alg;
    ctx->session_data.pss_saltlen = 0;
    return 1;
  default:
    return 0;
  }
}

static void *dpdkprov_rsa_enc_dec_newctx(void *provctx) {
  dpdkprov_rsa_enc_dec_ctx *ctx = OPENSSL_zalloc(sizeof(*ctx));
  if (!ctx) {
    log_error("failed to alloc dpdkprov_rsa_enc_dec_ctx");
    return NULL;
  }
  ctx->libctx = prov_libctx_of(provctx);
  return ctx;
}

static void dpdkprov_rsa_enc_dec_freectx(void *cctx) {
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)cctx;
  if (!ctx) return;
  if (ctx->ctx_status_session_created) {
    if (!dpdkprov_fe_protocol_remove_sess(&ctx->session_data)) {
      log_warn("failed to remove rsa enc/dec session");
    }
    ctx->ctx_status_session_created = 0;
    ctx->session_data.sess = NULL;
  }
  dpdkprov_rsa_free(ctx->rsa);
  EVP_MD_free(ctx->mgf1_md);
  EVP_MD_free(ctx->oaep_md);
  OPENSSL_free(ctx->oaep_label);
  OPENSSL_clear_free(ctx, sizeof(*ctx));
}

static int dpdkprov_rsa_init(void *vctx, void *vrsa, const OSSL_PARAM params[],
                            int operation) {
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)vctx;
  if (!ctx) {
    log_error("rsa_init: vctx is NULL");
    return 0;
  }
  
  if (!dpdkprov_rsa_up_ref(vrsa)) {
    log_error("failed to up ref for VCPROV_RSA");
    return 0;
  }

  ctx->rsa = vrsa;
  if (dpdkprov_rsa_bits(ctx->rsa) != 2048) {
    log_error("dpdkprov only supports rsa2048, got bits=%d",
              dpdkprov_rsa_bits(ctx->rsa));
    return 0;
  }
  ctx->operation = operation;
  ctx->ctx_status_inited = 1;
  ctx->ctx_status_session_created = 0;
  ctx->session_data.sess = NULL;

  switch (dpdkprov_rsa_test_flags(ctx->rsa, RSA_FLAG_TYPE_MASK)) {
    case RSA_FLAG_TYPE_RSA:
      ctx->pad_mode = RSA_PKCS1_PADDING;
      break;
    default:
      log_error("invalid rsa flag in %s", __func__);
      return 0;
  }

  return dpdkprov_rsa_enc_dec_set_ctx_params(ctx, params);
}

static int dpdkprov_rsa_einit(void *ctx, void *rsa, const OSSL_PARAM params[]) {
  log_trace("%s", __func__);
  return dpdkprov_rsa_init(ctx, rsa, params, EVP_PKEY_OP_ENCRYPT);
}

static int dpdkprov_rsa_dinit(void *ctx, void *rsa, const OSSL_PARAM params[]) {
  log_trace("%s", __func__);
  return dpdkprov_rsa_init(ctx, rsa, params, EVP_PKEY_OP_DECRYPT);
}
static int dpdkprov_rsa_enc_dec_set_ctx_params(void *vctx,
                                              const OSSL_PARAM params[]) {
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)vctx;
  if (!ctx) {
    log_error("rsa_enc_dec_set_ctx_params, null ptr ctx");
    return 0;
  }

  char mdname[VCPROV_RSA_ENC_DEC_MAX_NAME_SIZE] = "";
  char mdprops[VCPROV_RSA_ENC_DEC_PROPQUERY_SIZE] = "";
  char *str = NULL;
  int saw_tls_version_param = 0;

  const OSSL_PARAM *p;
  if (!params) {
    return 1;
  }

  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST);
  if (p != NULL) {
    str = mdname;
    if (!OSSL_PARAM_get_utf8_string(p, &str, sizeof(mdname))) {
      log_error("failed to get OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST");
      return 0;
    }

    p = OSSL_PARAM_locate_const(params,
                                OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS);
    if (p != NULL) {
      str = mdprops;
      if (!OSSL_PARAM_get_utf8_string(p, &str, sizeof(mdprops))) {
        log_error("failed to get OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST_PROPS");
        return 0;
      }
    }

    EVP_MD_free(ctx->oaep_md);
    ctx->oaep_md = EVP_MD_fetch(ctx->libctx, mdname, mdprops);
    if (ctx->oaep_md == NULL) {
      log_error("failed to fetch oaep_md");
      return 0;
    }
  }

  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE);
  if (p != NULL) {
    int pad_mode = 0;
    switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
      if (!OSSL_PARAM_get_int(p, &pad_mode)) {
        log_error("failed to get pad_mode");
        return 0;
      }
      break;
    case OSSL_PARAM_UTF8_STRING: {
      if (p->data == NULL) {
        log_error("p->data is NULL");
        return 0;
      }
      for (int i = 0; dpdkprov_padding_item[i].id != 0; i++) {
        if (strcmp(p->data, dpdkprov_padding_item[i].ptr) == 0) {
          pad_mode = dpdkprov_padding_item[i].id;
          break;
        }
      }
      break;
    }
    default:
      log_error("invalid param when locating OSSL_ASYM_CIPHER_PARAM_PAD_MODE");
      return 0;
    }

    if (pad_mode == RSA_PKCS1_PSS_PADDING) {
      // FIXME: QAT_Engine return 0 here, why?
      // we return 0 as well here, temporarily
      log_error("pad_mode is RSA_PKCS1_PSS_PADDING, do not support");
      return 0;
    }
    if (pad_mode == RSA_PKCS1_OAEP_PADDING && ctx->oaep_md == NULL) {
      ctx->oaep_md = EVP_MD_fetch(ctx->libctx, "SHA1",
                                  mdprops[0] != '\0' ? mdprops : NULL);
      if (ctx->oaep_md == NULL) {
        log_error("failed to get SHA1 as oaep_md");
        return 0;
      }
    }
    ctx->pad_mode = pad_mode;
  }

  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST);
  if (p != NULL) {
    str = mdname;
    if (!OSSL_PARAM_get_utf8_string(p, &str, sizeof(mdname))) {
      log_error("failed to get MGF1_DIGEST");
      return 0;
    }
    p = OSSL_PARAM_locate_const(params,
                                OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS);
    if (p != NULL) {
      str = mdprops;
      if (!OSSL_PARAM_get_utf8_string(p, &str, sizeof(mdprops))) {
        log_error("failed to get MGF1_DIGEST_PROPS");
        return 0;
      }
    } else {
      str = NULL;
    }
    EVP_MD_free(ctx->mgf1_md);
    ctx->mgf1_md = EVP_MD_fetch(ctx->libctx, mdname, str);
    if (ctx->mgf1_md == NULL) {
      return 0;
    }
  }

  p = OSSL_PARAM_locate_const(params, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL);
  if (p != NULL) {
    void *tmp_label = NULL;
    size_t tmp_labellen;
    if (!OSSL_PARAM_get_octet_string(p, &tmp_label, 0, &tmp_labellen)) {
      log_error("failed to get OAEP_LABEL");
      return 0;
    }
    OPENSSL_free(ctx->oaep_label);
    ctx->oaep_label = (unsigned char *)tmp_label;
    ctx->oaep_labellen = tmp_labellen;
  }

  p = OSSL_PARAM_locate_const(params,
                              OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION);
  if (p != NULL) {
    unsigned int client_version;
    if (!OSSL_PARAM_get_uint(p, &client_version)) {
      log_error("failed to get TLS_CLIENT_VERSION");
      return 0;
    }
    ctx->client_version = client_version;
    saw_tls_version_param = 1;
  }

  p = OSSL_PARAM_locate_const(params,
                              OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION);
  if (p != NULL) {
    unsigned int alt_version;
    if (!OSSL_PARAM_get_uint(p, &alt_version)) {
      log_error("failed to get TLS_NECOTIATED_VERSION");
      return 0;
    }
    ctx->alt_version = alt_version;
    saw_tls_version_param = 1;
  }

  /*
   * OpenSSL may use PKCS1 pad mode string for TLS RSA key-exchange decrypt
   * and pass TLS version params separately. In that case force TLS padding
   * behavior in provider decrypt path.
   */
  if (saw_tls_version_param && ctx->pad_mode == RSA_PKCS1_PADDING) {
    ctx->pad_mode = RSA_PKCS1_WITH_TLS_PADDING;
  }

  return 1;
}

static const OSSL_PARAM dpdkprov_rsa_enc_dec_known_settable_ctx_params[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST_PROPS, NULL, 0),
    OSSL_PARAM_octet_string(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, NULL, 0),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, NULL),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM *
dpdkprov_rsa_enc_dec_settable_ctx_params(ossl_unused void *cctx,
                                        ossl_unused void *provctx) {
  return dpdkprov_rsa_enc_dec_known_settable_ctx_params;
}

static int dpdkprov_rsa_enc_dec_get_ctx_params(void *cctx, OSSL_PARAM params[]) {
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)cctx;
  if (!ctx) {
    log_error("NULL ptr ctx");
    return 0;
  }

  OSSL_PARAM *p;
  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_PAD_MODE);
  if (p != NULL) {
    switch (p->data_type) {
    case OSSL_PARAM_INTEGER:
      if (!OSSL_PARAM_set_int(p, ctx->pad_mode)) {
        log_error("failed to set PAD_MODE");
        return 0;
      }
      break;
    case OSSL_PARAM_UTF8_STRING: {
      char *word = NULL;
      for (int i = 0; dpdkprov_padding_item[i].id != 0; i++) {
        if (ctx->pad_mode == (int)dpdkprov_padding_item[i].id) {
          word = dpdkprov_padding_item[i].ptr;
          break;
        }
      }
      if (word != NULL) {
        if (!OSSL_PARAM_set_utf8_string(p, word)) {
          log_error("failed to set PAD_MODE");
          return 0;
        } else {
          log_error("failed to get pad_mode_param in padding_item");
        }
      }
    } break;
    default:
      return 0;
    }
  }

  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST);
  if (p != NULL &&
      !OSSL_PARAM_set_utf8_string(
          p, ctx->oaep_md == NULL ? "" : EVP_MD_get0_name(ctx->oaep_md))) {
    log_error("failed to set OAEP_DIGEST");
    return 0;
  }

  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST);
  if (p != NULL) {
    EVP_MD *mgf1_md = ctx->mgf1_md == NULL ? ctx->oaep_md : ctx->mgf1_md;
    if (!OSSL_PARAM_set_utf8_string(
            p, mgf1_md == NULL ? "" : EVP_MD_get0_name(mgf1_md))) {
      log_error("failed to set MGF1_MD");
      return 0;
    }
  }

  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL);
  if (p != NULL &&
      !OSSL_PARAM_set_octet_ptr(p, ctx->oaep_label, ctx->oaep_labellen)) {
    log_error("failed to set OAEP_LABEL");
    return 0;
  }

  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION);
  if (p != NULL && !OSSL_PARAM_set_uint(p, ctx->client_version)) {
    log_error("failed to set CLIENT_VERSION");
    return 0;
  }

  p = OSSL_PARAM_locate(params, OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION);
  if (p != NULL && !OSSL_PARAM_set_uint(p, ctx->alt_version)) {
    log_error("failed to set NEGOTIATED_VERSION");
  }

  return 1;
}

static const OSSL_PARAM dpdkprov_rsa_enc_dec_known_gettable_ctx_params[] = {
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, NULL, 0),
    OSSL_PARAM_utf8_string(OSSL_ASYM_CIPHER_PARAM_MGF1_DIGEST, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL, OSSL_PARAM_OCTET_PTR,
                    NULL, 0),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_CLIENT_VERSION, NULL),
    OSSL_PARAM_uint(OSSL_ASYM_CIPHER_PARAM_TLS_NEGOTIATED_VERSION, NULL),
    OSSL_PARAM_END};

static const OSSL_PARAM *
dpdkprov_rsa_enc_dec_gettable_ctx_params(ossl_unused void *cctx,
                                        ossl_unused void *provctx) {
  return dpdkprov_rsa_enc_dec_known_gettable_ctx_params;
}

static int dpdkprov_rsa_encrypt(void *cctx, unsigned char *out, size_t *outlen,
                               size_t outsize, const unsigned char *in,
                               size_t inlen) {
  log_trace("enter dpdkprov_rsa_encrypt");
  int ret = 0;
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)cctx;

  // 1. status check
  if (!ctx || !out || !in || !outlen) {
    log_error("nullptr in passed in params");
    return 0;
  }

  // 2. create session
  if (!ctx->ctx_status_session_created) {
    log_trace("going to trans into rsa_key_data");
    if (!VC_RSA_to_rsa_data(ctx->rsa, &(ctx->session_data.key_data))) {
      log_error("failed to convert into rsa_key_data");
      return 0;
    }
    if (!dpdkprov_rsa_encdec_prepare_sess_cfg(ctx)) {
      log_error("failed to prepare rsa enc session config");
      return 0;
    }
    if (!dpdkprov_fe_protocol_create_sess(&(ctx->session_data))) {
      log_error("failed to create session in frontend");
      return 0;
    }
    log_trace("dpdkprov_fe_protocol_create_sess success");
    ctx->ctx_status_session_created = 1;
  }

  // 3. data prepare
  if (inlen > RSA_MAX_KEY_SIZE_BYTES) {
    log_error("inlen: %d > RSA_MAX_KEY_SIZE_BYTES: %d", inlen,
              RSA_MAX_KEY_SIZE_BYTES);
    return 0;
  }
  // 3.1 text
  struct rte_mbuf *text_mbuf = rte_pktmbuf_alloc(pktmbuf_mempool);
  if (!text_mbuf ||
      rte_pktmbuf_append(text_mbuf, RSA_MAX_KEY_SIZE_BYTES) == 0) {
    log_error("text_mbuf alloc failed");
    goto cleanup;
  }
  uint8_t *text_ptr = rte_pktmbuf_mtod(text_mbuf, uint8_t *);
  memcpy(text_ptr, in, inlen);
  // 3.2 cipher
  struct rte_mbuf *cipher_mbuf = rte_pktmbuf_alloc(pktmbuf_mempool);
  if (!cipher_mbuf ||
      rte_pktmbuf_append(cipher_mbuf, RSA_MAX_KEY_SIZE_BYTES) == 0) {
    log_error("cipher_mbuf alloc failed");
    goto cleanup;
  }
  uint8_t *cipher_ptr = rte_pktmbuf_mtod(cipher_mbuf, uint8_t *);

  // 4. crypto op allocation
  struct rte_crypto_op *op =
      rte_crypto_op_alloc(crypto_op_mempool, RTE_CRYPTO_OP_TYPE_ASYMMETRIC);
  bool op_enqueued = false;
  bool op_completed = false;
  if (!op) {
    log_error("crypto op alloc failed");
    goto cleanup;
  }

  // 5. fill in op
  rte_crypto_op_attach_asym_session(op, ctx->session_data.sess);
  op->asym->rsa.op_type = RTE_CRYPTO_ASYM_OP_ENCRYPT;
  // FIXME: rsa.message.data requires uint8_t, instead of mbuf!
  op->asym->rsa.message.data = text_ptr;
  op->asym->rsa.message.length = inlen;
  op->asym->rsa.cipher.data = cipher_ptr;
  op->asym->rsa.cipher.length = RSA_MAX_KEY_SIZE_BYTES;

  // 6. submit to cryptodev directly
  if (!dpdkprov_fe_submit_op_sync(op)) {
    log_error("failed to submit crypto op to cryptodev");
    goto cleanup;
  }
  op_enqueued = true;
  op_completed = true;

  if (op->status != RTE_CRYPTO_OP_STATUS_SUCCESS) {
    log_error("crypto operation process failed at backend");
    goto cleanup;
  } else {
    log_trace("op status is SUCCESS");
  }

  // 8. copy result
  uint8_t *result_ptr = op->asym->rsa.cipher.data;
  if (outsize < RSA_MAX_KEY_SIZE_BYTES) {
    log_error("outsize: %zu < RSA_MAX_KEY_SIZE_BYTES: %zu", outsize,
              RSA_MAX_KEY_SIZE_BYTES);
    goto cleanup;
  }
  memcpy(out, result_ptr, RSA_MAX_KEY_SIZE_BYTES);
  *outlen = RSA_MAX_KEY_SIZE_BYTES;
  ret = 1;

cleanup:
  if (text_mbuf && (!op_enqueued || op_completed))
    rte_pktmbuf_free(text_mbuf);
  if (cipher_mbuf && (!op_enqueued || op_completed))
    rte_pktmbuf_free(cipher_mbuf);
  if (op && (!op_enqueued || op_completed))
    rte_crypto_op_free(op);
  return ret;
}

static int dpdkprov_rsa_decrypt(void *cctx, unsigned char *out, size_t *outlen,
                               size_t outsize, const unsigned char *in,
                               size_t inlen) {
  log_trace("enter dpdkprov_rsa_decrypt");
  int ret = 0;
  log_trace("entering dpdkprov_rsa_encrypt");
  dpdkprov_rsa_enc_dec_ctx *ctx = (dpdkprov_rsa_enc_dec_ctx *)cctx;

  // 1. status check
  if (!ctx || !out || !in || !outlen) {
    log_error("nullptr in passed in params");
    return 0;
  }

  // 2. create session
  if (!ctx->ctx_status_session_created) {
    if (!VC_RSA_to_rsa_data(ctx->rsa, &(ctx->session_data.key_data))) {
      log_error("failed to convert to rsa_key_data");
      return 0;
    }
    if (!dpdkprov_rsa_encdec_prepare_sess_cfg(ctx)) {
      log_error("failed to prepare rsa dec session config");
      return 0;
    }
    if (!dpdkprov_fe_protocol_create_sess(&(ctx->session_data))) {
      log_error("failed to create session in frontend");
      return 0;
    }
    log_trace("dpdkprov_fe_protocol_create_sess success");
    ctx->ctx_status_session_created = 1;
  }

  // 3. data prepare
  if (inlen > RSA_MAX_KEY_SIZE_BYTES) {
    log_error("inlen: %d > RSA_MAX_KEY_SIZE_BYTES: %d", inlen,
              RSA_MAX_KEY_SIZE_BYTES);
    return 0;
  }
  // 3.1 cipher
  struct rte_mbuf *cipher_mbuf = rte_pktmbuf_alloc(pktmbuf_mempool);
  if (!cipher_mbuf ||
      rte_pktmbuf_append(cipher_mbuf, RSA_MAX_KEY_SIZE_BYTES) == 0) {
    log_error("text_mbuf alloc failed");
    goto cleanup;
  }
  uint8_t *cipher_ptr = rte_pktmbuf_mtod(cipher_mbuf, uint8_t *);
  memcpy(cipher_ptr, in, inlen);
  // 3.2 result
  struct rte_mbuf *decrypt_mbuf = rte_pktmbuf_alloc(pktmbuf_mempool);
  if (!decrypt_mbuf ||
      rte_pktmbuf_append(decrypt_mbuf, RSA_MAX_KEY_SIZE_BYTES) == 0) {
    log_error("cipher_mbuf alloc failed");
    goto cleanup;
  }
  uint8_t *decrypt_ptr = rte_pktmbuf_mtod(decrypt_mbuf, uint8_t *);

  // 4. crypto op allocation
  struct rte_crypto_op *op =
      rte_crypto_op_alloc(crypto_op_mempool, RTE_CRYPTO_OP_TYPE_ASYMMETRIC);
  bool op_enqueued = false;
  bool op_completed = false;
  if (!op) {
    log_error("crypto op alloc failed");
    goto cleanup;
  }

  // 5. fill in op
  rte_crypto_op_attach_asym_session(op, ctx->session_data.sess);
  op->asym->rsa.op_type = RTE_CRYPTO_ASYM_OP_DECRYPT;
  op->asym->rsa.cipher.data = cipher_ptr;
  op->asym->rsa.cipher.length = RSA_MAX_KEY_SIZE_BYTES;
  op->asym->rsa.message.data = decrypt_ptr;
  op->asym->rsa.message.length = RSA_MAX_KEY_SIZE_BYTES;

  // 6. submit to cryptodev directly
  if (!dpdkprov_fe_submit_op_sync(op)) {
    log_error("failed to submit crypto op to cryptodev");
    goto cleanup;
  }
  op_enqueued = true;
  op_completed = true;

  if (op->status != RTE_CRYPTO_OP_STATUS_SUCCESS) {
    log_error("crypto operation process failed at backend");
    goto cleanup;
  } else {
    log_trace("op status is SUCCESS");
  }

  // 8. copy result
  uint8_t *result_ptr = op->asym->rsa.message.data;
  *outlen = op->asym->rsa.message.length;

  if (ctx->pad_mode == RSA_PKCS1_WITH_TLS_PADDING) {
    if (outsize < VCPROV_TLS_PREMASTER_LEN) {
      log_error("outsize: %zu < tls premaster len: %d", outsize,
                VCPROV_TLS_PREMASTER_LEN);
      goto cleanup;
    }
    if (!dpdkprov_rsa_tls_extract_premaster(ctx, result_ptr, *outlen, out)) {
      log_error("failed to extract TLS premaster secret");
      goto cleanup;
    }
    log_trace("tls rsa decrypt handled: inlen=%zu outlen=%zu client_version=0x%04x negotiated=0x%04x pms_ver=0x%02x%02x",
              inlen, *outlen, ctx->client_version, ctx->alt_version, out[0], out[1]);
    *outlen = VCPROV_TLS_PREMASTER_LEN;
    ret = 1;
    goto cleanup;
  }

  if (outsize < *outlen) {
    log_error("outsize: %zu < decrypted_data_len: %zu", outsize, *outlen);
    goto cleanup;
  }
  memcpy(out, result_ptr, *outlen);
  ret = 1;

cleanup:
  if (cipher_mbuf && (!op_enqueued || op_completed))
    rte_pktmbuf_free(cipher_mbuf);
  if (decrypt_mbuf && (!op_enqueued || op_completed))
    rte_pktmbuf_free(decrypt_mbuf);
  if (op && (!op_enqueued || op_completed))
    rte_crypto_op_free(op);
  return ret;
}

const OSSL_DISPATCH dpdkprov_rsa2048_enc_dec_functions[] = {
    {OSSL_FUNC_ASYM_CIPHER_NEWCTX, (void (*)(void))dpdkprov_rsa_enc_dec_newctx},
    {OSSL_FUNC_ASYM_CIPHER_FREECTX,
     (void (*)(void))dpdkprov_rsa_enc_dec_freectx},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT_INIT, (void (*)(void))dpdkprov_rsa_einit},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT_INIT, (void (*)(void))dpdkprov_rsa_dinit},
    {OSSL_FUNC_ASYM_CIPHER_ENCRYPT, (void (*)(void))dpdkprov_rsa_encrypt},
    {OSSL_FUNC_ASYM_CIPHER_DECRYPT, (void (*)(void))dpdkprov_rsa_decrypt},
    {OSSL_FUNC_ASYM_CIPHER_GET_CTX_PARAMS,
     (void (*)(void))dpdkprov_rsa_enc_dec_get_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_SET_CTX_PARAMS,
     (void (*)(void))dpdkprov_rsa_enc_dec_set_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_GETTABLE_CTX_PARAMS,
     (void (*)(void))dpdkprov_rsa_enc_dec_gettable_ctx_params},
    {OSSL_FUNC_ASYM_CIPHER_SETTABLE_CTX_PARAMS,
     (void (*)(void))dpdkprov_rsa_enc_dec_settable_ctx_params},
    {0, NULL},
};
