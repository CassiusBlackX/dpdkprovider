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
static OSSL_FUNC_provider_teardown_fn dpdkprov_teardown;
// define params that can be given to the core
static OSSL_FUNC_provider_get_params_fn dpdkprov_get_params;
static OSSL_FUNC_provider_gettable_params_fn dpdkprov_gettable_params;
// return function pointers to OpenSSL libraries to functions of
// this provider's modules
static OSSL_FUNC_provider_query_operation_fn dpdkprov_query_operation;
// providers capabilities up front without having to
// enumerate all functions of provider
static OSSL_FUNC_provider_get_capabilities_fn dpdkprov_get_capabilities;
// perform known answer tests on itseld
static OSSL_FUNC_provider_self_test_fn dpdkprov_self_test;

OSSL_LIB_CTX *prov_libctx_of(dpdkprov_prov_ctx *ctx) {
  if (ctx == NULL)
    return NULL;
  return ctx->libctx;
}

static void dpdkprov_teardown(void *provctx) {
  log_debug("dpdkprov provider teardown");
  dpdkprov_fe_protocol_engine_cleanup();

  if (provctx) {
    dpdkprov_prov_ctx *dpdkprov_ctx = (dpdkprov_prov_ctx *)provctx;
    OSSL_PROVIDER_unload(dpdkprov_ctx->app_base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->default_prov);
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
  }
}

static const OSSL_PARAM dpdkprov_provider_param_types[] = {
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_NAME, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_VERSION, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_BUILDINFO, OSSL_PARAM_UTF8_PTR, NULL, 0),
    OSSL_PARAM_DEFN(OSSL_PROV_PARAM_STATUS, OSSL_PARAM_INTEGER, NULL, 0),
};

static const OSSL_PARAM *dpdkprov_gettable_params(void *provctx) {
  return dpdkprov_provider_param_types;
}

static int dpdkprov_get_params(void *provctx, OSSL_PARAM params[]) {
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

// extern const OSSL_DISPATCH dpdkprov_aes_128_cbc_fucntions[];
// extern const OSSL_DISPATCH dpdkprov_aes_256_cbc_fucntions[];

// static const OSSL_ALGORITHM_CAPABLE dpdkprov_default_ciphers[] = {
//   // ALG(VCPROV_PROVIDER_NAMES_AES_128_CBC, dpdkprov_aes_128_cbc_fucntions),
//   ALG(VCPROV_PROVIDER_NAMES_AES_256_CBC, dpdkprov_aes_256_cbc_fucntions),

//   // the following line must be kept to indicate the end of array
//   {{NULL, NULL, NULL}, NULL},
// };

// static OSSL_ALGORITHM
// dpdkprov_exported_sym_ciphers[OSSL_NELEM(dpdkprov_default_ciphers)];

extern const OSSL_DISPATCH dpdkprov_rsa2048_enc_dec_functions[];
static const OSSL_ALGORITHM dpdkprov_exported_asym_ciphers[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, dpdkprov_rsa2048_enc_dec_functions,
     "dpdkprov rsa asym cipher implementation"},
    {NULL, NULL, NULL},
};
extern const OSSL_DISPATCH dpdkprov_rsa_keymgmt_functions[];
static const OSSL_ALGORITHM dpdkprov_exported_keymgmt[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, dpdkprov_rsa_keymgmt_functions,
     "dpdkprov rsa keymgmt implementation"},
    {NULL, NULL, NULL},
};
extern const OSSL_DISPATCH dpdkprov_rsa_signature_functions[];
static const OSSL_ALGORITHM dpdkprov_exported_signature[] = {
    {"RSA", VCPROV_DEFAULT_PROPERTIES, dpdkprov_rsa_signature_functions,
     "dpdkprov rsa signature implementation"},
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
dpdkprov_query_operation(void *provctx, int operation_id, int *no_cache) {
  if (no_cache)
    *no_cache = 0;

  switch (operation_id) {
  // case OSSL_OP_CIPHER:
  // log_debug("query dpdkprov ciphers!");
  // return dpdkprov_exported_sym_ciphers;
  case OSSL_OP_ASYM_CIPHER:
    log_debug("query dpdkprov asym ciphers!");
    return dpdkprov_exported_asym_ciphers;
  case OSSL_OP_KEYMGMT:
    log_debug("query dpdkprov keymgmt");
    return dpdkprov_exported_keymgmt;
  case OSSL_OP_SIGNATURE:
    log_debug("query dpdkprov signature");
    return dpdkprov_exported_signature;
  default:
    log_warn("query unsupported operation: %s",
             operation_id2name(operation_id));
    return NULL;
  }
}

static int dpdkprov_get_capabilities(void *provctx, const char *capability,
                                    OSSL_CALLBACK *cb, void *arg) {
  log_warn("unimplement dpdkprov get capabilities, but return 1");
  return 1;
}

// functions provided by the core
static OSSL_FUNC_core_gettable_params_fn *c_gettable_params = NULL;
static OSSL_FUNC_core_get_params_fn *c_get_params = NULL;
static OSSL_FUNC_core_get_libctx_fn *c_get_libctx = NULL;

static const OSSL_DISPATCH dpdkprov_dispatch_table[] = {
    {OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))dpdkprov_teardown},
    {OSSL_FUNC_PROVIDER_GETTABLE_PARAMS,
     (void (*)(void))dpdkprov_gettable_params},
    {OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))dpdkprov_get_params},
    {OSSL_FUNC_PROVIDER_QUERY_OPERATION,
     (void (*)(void))dpdkprov_query_operation},
    {OSSL_FUNC_PROVIDER_GET_CAPABILITIES,
     (void (*)(void))dpdkprov_get_capabilities},
    // the following line must be kept to indicate the end of arr
    {0, NULL},
};

static void
dpdkprov_prov_cache_exported_algorithms(const OSSL_ALGORITHM_CAPABLE *in,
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

  if (!dpdkprov_fe_protocol_engine_init(NULL)) {
    log_error("failed at dpdkprov_fe_protocol_engine_init");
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

  dpdkprov_prov_ctx *dpdkprov_ctx = OPENSSL_zalloc(sizeof(dpdkprov_prov_ctx));
  if (!dpdkprov_ctx) {
    log_error("failed to create dpdkprov_prov_ctx");
    return 0;
  }
  dpdkprov_ctx->handle = handle;
  dpdkprov_ctx->libctx =
      (OSSL_LIB_CTX *)OSSL_LIB_CTX_new_from_dispatch(handle, in);
  if (dpdkprov_ctx->libctx == NULL) {
    log_error("failed to create child libctx for provider");
    dpdkprov_fe_protocol_engine_cleanup();
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  dpdkprov_ctx->default_prov = OSSL_PROVIDER_load(dpdkprov_ctx->libctx, "default");
  if (dpdkprov_ctx->default_prov == NULL) {
    log_error("failed to load default provider into child libctx");
    dpdkprov_fe_protocol_engine_cleanup();
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  dpdkprov_ctx->base_prov = OSSL_PROVIDER_load(dpdkprov_ctx->libctx, "base");
  if (dpdkprov_ctx->base_prov == NULL) {
    log_error("failed to load base provider into child libctx");
    dpdkprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(dpdkprov_ctx->default_prov);
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  /*
   * Ensure non-offloaded primitives (e.g. RAND/CTR-DRBG) are available in the
   * application's libctx when only -provider dpdkprov is specified.
   */
  dpdkprov_ctx->app_default_prov =
      OSSL_PROVIDER_load(NULL, "default");
  if (dpdkprov_ctx->app_default_prov == NULL) {
    log_error("failed to load default provider into app libctx");
    dpdkprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(dpdkprov_ctx->base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->default_prov);
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  dpdkprov_ctx->app_base_prov = OSSL_PROVIDER_load(NULL, "base");
  if (dpdkprov_ctx->app_base_prov == NULL) {
    log_error("failed to load base provider into app libctx");
    dpdkprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(dpdkprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->default_prov);
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  /*
   * Prefer dpdkprov implementations where available (notably RSA), but allow
   * fallback to default/base for operations this provider does not implement
   * (e.g. TLS ciphers/digests/decoders used by nginx startup).
   */
  if (!EVP_set_default_properties(NULL, "?provider=dpdkprov")) {
    log_error("failed to set global default properties to ?provider=dpdkprov");
    dpdkprov_fe_protocol_engine_cleanup();
    OSSL_PROVIDER_unload(dpdkprov_ctx->app_base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->app_default_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->base_prov);
    OSSL_PROVIDER_unload(dpdkprov_ctx->default_prov);
    OSSL_LIB_CTX_free(dpdkprov_ctx->libctx);
    OPENSSL_free(dpdkprov_ctx);
    return 0;
  }

  *provctx = (void *)dpdkprov_ctx;

  *out = dpdkprov_dispatch_table;
  // dpdkprov_prov_cache_exported_algorithms(dpdkprov_default_ciphers,
  // dpdkprov_exported_sym_ciphers);

  log_info("dpdkprov provider init success");
  return 1;
}
