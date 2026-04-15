#ifndef VCPROV_GUEST_FE_PROVIDER_H
#define VCPROV_GUEST_FE_PROVIDER_H

#include <openssl/async.h>
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/types.h>
#include <stdatomic.h>
#define VCPROV_PROVIDER_NAME_STR "dpdkprov OpenSSL Provider"
#define VCPROV_PROVIDER_VERSION_STR "v0.0.1"
#define VCPROV_PROVIDER_BUILD_INFO_STR "dpdkprov OpenSSL Provider v0.0.1"

typedef struct dpdkprov_provider_ctx_st {
  const OSSL_CORE_HANDLE* handle;
  OSSL_LIB_CTX *libctx;
  OSSL_PROVIDER *default_prov;
  OSSL_PROVIDER *base_prov;
  OSSL_PROVIDER *app_default_prov;
  OSSL_PROVIDER *app_base_prov;
} dpdkprov_prov_ctx;

OSSL_LIB_CTX* prov_libctx_of(dpdkprov_prov_ctx *ctx);

#define OSSL_NELEM(x)    (sizeof(x)/sizeof((x)[0]))
#define VCPROV_PROVIDER_NAMES_AES_128_CBC "AES-128-CBC"
#define VCPROV_PROVIDER_NAMES_AES_256_CBC "AES-256-CBC"

# define ALGC(NAMES, FUNC, CHECK) { { NAMES, VCPROV_DEFAULT_PROPERTIES, FUNC }, CHECK }
# define ALG(NAMES, FUNC) ALGC(NAMES, FUNC, NULL)
static const char VCPROV_DEFAULT_PROPERTIES[] = "provider=dpdkprov";
typedef struct dpdkprov_alg_capable_st {
  OSSL_ALGORITHM alg;
  int (*capable)(void);
} OSSL_ALGORITHM_CAPABLE;


typedef struct {
  _Atomic int val;
} VCPROV_REF_COUNT;

static inline int dpdkprov_new_ref(VCPROV_REF_COUNT *refcnt, int n) {
  refcnt->val = n;
  return 1;
}

static inline int dpdkprov_get_ref(VCPROV_REF_COUNT *refcnt, int *ret) {
  *ret = atomic_load_explicit(&refcnt->val, memory_order_acquire);
  return 1;
}

static inline int dpdkprov_up_ref(VCPROV_REF_COUNT *refcnt, int *ret) {
  *ret = atomic_fetch_add_explicit(&refcnt->val, 1, memory_order_relaxed) + 1;
  return 1;
}

static inline int dpdkprov_down_ref(VCPROV_REF_COUNT *refcnt, int *ret) {
  *ret = atomic_fetch_sub_explicit(&refcnt->val, 1, memory_order_release) - 1;
  if (*ret == 0) {
    atomic_thread_fence(memory_order_acquire);
  }
  return 1;
}

#endif // VCPROV_GUEST_FE_PROVIDER_H
