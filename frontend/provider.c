#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/rand.h>
#include <openssl/types.h>

#include <log.h>
#include <stdlib.h>
#include <string.h>

#include "protocol.h"
#include "provider.h"

// for OpenSSL to get information about the provider
// shutdown provider and destroy its context
static OSSL_FUNC_provider_teardown_fn vcprov_teardown;
// define params that can be given to the core
static OSSL_FUNC_provider_get_params_fn vcprov_get_params;
static OSSL_FUNC_provider_gettable_params_fn vcprov_gettable_params;
// return function pointers to OpenSSL libraries to functions of
// this provider's modules
static OSSL_FUNC_provider_query_operation_fn vcprov_query_operation;
// providers capabilities up front without having to
// enumerate all functions of provider
static OSSL_FUNC_provider_get_capabilities_fn vcprov_get_capabilities;
// perform known answer tests on itseld
static OSSL_FUNC_provider_self_test_fn vcprov_self_test;

OSSL_LIB_CTX *prov_libctx_of(vcprov_prov_ctx *ctx) {
  if (ctx == NULL)
    return NULL;
  return ctx->libctx;
}

static void vcprov_teardown(void *provctx) {
  log_debug("vcprov provider teardown");
  vcprov_fe_protocol_engine_cleanup();

  if (provctx) {
    vcprov_prov_ctx *vcprov_ctx = (vcprov_prov_ctx *)provctx;
    OSSL_PROVIDER_unload(vcprov_ctx->app_base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->default_prov);
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
  }
}

static const OSSL_PARAM vcprov_provider_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
};

static const OSSL_PARAM *vcprov_gettable_params(void *provctx) {
  return vcprov_provider_param_types;
}

static int vcprov_get_params(void *provctx, OSSL_PARAM params[]) {
  OSSL_PARAM *p;
  p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
  if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, VCPROV_PROVIDER_NAME_STR))
    return 0;
  p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
  if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, VCPROV_PROVIDER_VERSION_STR))
    return 0;
  p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
  if (p != NULL &&
      !OSSL_PARAM_set_utf8_ptr(p, VCPROV_PROVIDER_BUILD_INFO_STR))
    return 0;
  p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_STATUS);
  if (p != NULL && !OSSL_PARAM_set_int(p, 1))
    return 0;

  return 1;
}

// extern const OSSL_DISPATCH vcprov_aes_128_cbc_fucntions[];
// extern const OSSL_DISPATCH vcprov_aes_256_cbc_fucntions[];

// static const OSSL_ALGORITHM_CAPABLE vcprov_default_ciphers[] = {
//   // ALG(VCPROV_PROVIDER_NAMES_AES_128_CBC, vcprov_aes_128_cbc_fucntions),
//   ALG(VCPROV_PROVIDER_NAMES_AES_256_CBC, vcprov_aes_256_cbc_fucntions),

//   // the following line must be kept to indicate the end of array
//   {{NULL, NULL, NULL}, NULL},
// };

// static OSSL_ALGORITHM
// vcprov_exported_sym_ciphers[OSSL_NELEM(vcprov_default_ciphers)];

extern const OSSL_DISPATCH vcprov_rsa2048_enc_dec_functions[];
static const OSSL_ALGORITHM vcprov_exported_asym_ciphers[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, vcprov_rsa2048_enc_dec_functions,
     "vcprov rsa asym cipher implementation"},
    {NULL, NULL, NULL},
};
extern const OSSL_DISPATCH vcprov_rsa_keymgmt_functions[];
static const OSSL_ALGORITHM vcprov_exported_keymgmt[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, vcprov_rsa_keymgmt_functions,
     "vcprov rsa keymgmt implementation"},
    {NULL, NULL, NULL},
};
extern const OSSL_DISPATCH vcprov_rsa_signature_functions[];
static const OSSL_ALGORITHM vcprov_exported_signature[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, vcprov_rsa_signature_functions,
     "vcprov rsa signature implementation"},
    {NULL, NULL, NULL},
};

// DEBUG helper function
static const char *operation_id2name(int operation_id) {
  switch (operation_id) {
  case OSSL_OP_DIGEST:
    return "OSSL_OP_DIGEST";
  case OSSL_OP_CIPHER:
    return "OSSL_OP_CIPHER";
  case OSSL_OP_MAC:
    return "OSSL_OP_MAC";
  case OSSL_OP_KDF:
    return "OSSL_OP_KDF";
  case OSSL_OP_RAND:
    return "OSSL_OP_RAND";
  case OSSL_OP_KEYMGMT:
    return "OSSL_OP_KEYMGMT";
  case OSSL_OP_KEYEXCH:
    return "OSSL_OP_KEYEXCH";
  case OSSL_OP_SIGNATURE:
    return "OSSL_OP_SIGNATURE";
  case OSSL_OP_ASYM_CIPHER:
    return "OSSL_OP_ASYM_CIPHER";
  case OSSL_OP_KEM:
    return "OSSL_OP_KEM";
    /* New section for non-EVP operations */
  case OSSL_OP_ENCODER:
    return "OSSL_OP_ENCODER";
  case OSSL_OP_DECODER:
    return "OSSL_OP_DECODER";
  case OSSL_OP_STORE:
    return "OSSL_OP_STORE";
  default:
    return "UNKNOWN OPERATION ID!";
  }
}

static const OSSL_ALGORITHM *
vcprov_query_operation(void *provctx, int operation_id, int *no_cache) {
  if (no_cache)
    *no_cache = 0;

  switch (operation_id) {
  // case OSSL_OP_CIPHER:
  // log_debug("query vcprov ciphers!");
  // return vcprov_exported_sym_ciphers;
  case OSSL_OP_ASYM_CIPHER:
    log_debug("query vcprov asym ciphers!");
    return vcprov_exported_asym_ciphers;
  case OSSL_OP_KEYMGMT:
    log_debug("query vcprov keymgmt");
    return vcprov_exported_keymgmt;
  case OSSL_OP_SIGNATURE:
    log_debug("query vcprov signature");
    return vcprov_exported_signature;
  default:
    log_warn("query unsupported operation: %s",
             operation_id2name(operation_id));
    return NULL;
  }
}

static int vcprov_get_capabilities(void *provctx, const char *capability,
                                    OSSL_CALLBACK *cb, void *arg) {
  log_warn("unimplement vcprov get capabilities, but return 1");
  return 1;
}

// functions provided by the core
static OSSL_FUNC_core_gettable_params_fn *c_gettable_params = NULL;
static OSSL_FUNC_core_get_params_fn *c_get_params = NULL;
static OSSL_FUNC_core_get_libctx_fn *c_get_libctx = NULL;

static const OSSL_DISPATCH vcprov_dispatch_table[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))vcprov_teardown},
    {OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
     (void (*)(void))vcprov_gettable_params},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))vcprov_get_params},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION,
     (void (*)(void))vcprov_query_operation},
    {OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
     (void (*)(void))vcprov_get_capabilities},
    // the following line must be kept to indicate the end of arr
    {0, NULL},
};

static void
vcprov_prov_cache_exported_algorithms(const OSSL_ALGORITHM_CAPABLE *in,
                                       OSSL_ALGORITHM *out) {
  int i, j;
  if (out[0].algorithm_names == NULL) {
    for (i = j = 0; in[i].alg.algorithm_names != NULL; ++i) {
      if (in[i].capable == NULL || in[i].capable())
        out[j++] = in[i].alg;
    }
    out[j++] = in[i].alg;
  }
}

int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
                       const OSSL_DISPATCH **out, void **provctx) {
  log_set_level(LOG_INFO);
  const OSSL_DISPATCH *core_in = in;

  if (!vcprov_fe_protocol_engine_init(NULL)) {
    log_error("failed at vcprov_fe_protocol_engine_init");
    return 0;
  }

  for (; core_in->function_id != 0; core_in++) {
    switch (core_in->function_id) {
    case OSSL_FUNC_CORE_GETTABLE_PARAMS:
      c_gettable_params = OSSL_FUNC_core_gettable_params(core_in);
      break;
    case OSSL_FUNC_CORE_GET_PARAMS:
      c_get_params = OSSL_FUNC_core_get_params(core_in);
      break;
    case OSSL_FUNC_CORE_GET_LIBCTX:
      c_get_libctx = OSSL_FUNC_core_get_libctx(core_in);
      break;
    default:
      // unknown stuffs, ignore
      break;
    }
  }

  vcprov_prov_ctx *vcprov_ctx = OPENSSL_zalloc(sizeof(vcprov_prov_ctx));
  if (!vcprov_ctx) {
    log_error("failed to create vcprov_prov_ctx");
    return 0;
  }
  vcprov_ctx->handle = handle;
  vcprov_ctx->libctx =
      (OSSL_LIB_CTX *)OSSL_LIB_CTX_new_from_dispatch(handle, in);
  if (vcprov_ctx->libctx == NULL) {
    log_error("failed to create child libctx for provider");
    vcprov_fe_protocol_engine_cleanup();
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  vcprov_ctx->default_prov = OSSL_PROVIDER_load(vcprov_ctx->libctx, "default");
  if (vcprov_ctx->default_prov == NULL) {
    log_error("failed to load default provider into child libctx");
    vcprov_fe_protocol_engine_cleanup();
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  vcprov_ctx->base_prov = OSSL_PROVIDER_load(vcprov_ctx->libctx, "base");
  if (vcprov_ctx->base_prov == NULL) {
    log_error("failed to load base provider into child libctx");
    vcprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(vcprov_ctx->default_prov);
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  /*
   * Ensure non-offloaded primitives (e.g. RAND/CTR-DRBG) are available in the
   * application's libctx when only -provider vcprov is specified.
   */
  vcprov_ctx->app_default_prov =
      OSSL_PROVIDER_load(NULL, "default");
  if (vcprov_ctx->app_default_prov == NULL) {
    log_error("failed to load default provider into app libctx");
    vcprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(vcprov_ctx->base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->default_prov);
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  vcprov_ctx->app_base_prov = OSSL_PROVIDER_load(NULL, "base");
  if (vcprov_ctx->app_base_prov == NULL) {
    log_error("failed to load base provider into app libctx");
    vcprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(vcprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->default_prov);
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  /*
   * Prefer vcprov implementations where available (notably RSA), but allow
   * fallback to default/base for operations this provider does not implement
   * (e.g. TLS ciphers/digests/decoders used by nginx startup).
   */
  if (!EVP_set_default_properties(NULL, "?provider=vcprov")) {
    log_error("failed to set global default properties to ?provider=vcprov");
    vcprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(vcprov_ctx->app_base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->base_prov);
    OSSL_PROVIDER_unload(vcprov_ctx->default_prov);
    OSSL_LIB_CTX_free(vcprov_ctx->libctx);
    OPENSSL_free(vcprov_ctx);
    return 0;
  }

  *provctx = (void *)vcprov_ctx;

  *out = vcprov_dispatch_table;
  // vcprov_prov_cache_exported_algorithms(vcprov_default_ciphers,
  // vcprov_exported_sym_ciphers);

  log_info("vcprov provider init success");
  return 1;
}
