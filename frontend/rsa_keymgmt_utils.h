#ifndef VCPROV_GUEST_FE_RSA_KEYMGMT_UTILS_H
#define VCPROV_GUEST_FE_RSA_KEYMGMT_UTILS_H

#include "rsa.h"
#include <openssl/types.h>
#define RSA_KEY_TYPES() \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_N, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_E, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_D, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_FACTOR1, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_FACTOR2, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_EXPONENT1, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_EXPONENT2, NULL, 0), \
OSSL_PARAM_BN(OSSL_PKEY_PARAM_RSA_COEFFICIENT1, NULL, 0), 

VCPROV_RSA *dpdkprov_rsa_new_with_ctx(OSSL_LIB_CTX *libctx);
int dpdkprov_pss_params_fromdata(VCPROV_RSA_PSS_PARAMS_30 *pss_params, int *default_sets, const OSSL_PARAM params[], int rsa_type, OSSL_LIB_CTX *libctx);
int dpdkprov_rsa_todata(VCPROV_RSA *rsa, OSSL_PARAM_BLD *bld, OSSL_PARAM params[], int include_private);
int dpdkprov_rsa_pss_params_30_todata(const VCPROV_RSA_PSS_PARAMS_30 *pss, OSSL_PARAM_BLD *bld, OSSL_PARAM params[]);
int dpdkprov_rsa_pss_params_30_hashalg(const VCPROV_RSA_PSS_PARAMS_30 *rsa_pss_params);
const char* dpdkprov_rsa_oaeppss_nid2name(int md);
int dpdkprov_rsa_oaeppss_md2nid(const EVP_MD *md);
int dpdkprov_rsa_pss_params_30_copy(VCPROV_RSA_PSS_PARAMS_30 *to, const VCPROV_RSA_PSS_PARAMS_30* from);
int import_rsa_private_key(VCPROV_RSA* rsa, const OSSL_PARAM params[], int include_private);
OSSL_LIB_CTX* dpdkprov_rsa_get0_libctx(VCPROV_RSA* r);
VCPROV_RSA_PSS_PARAMS_30* dpdkprov_rsa_get0_pss_params_30(VCPROV_RSA *r);
const char *nid2name(int meth, const OSSL_ITEM* items, size_t items_n);
int dpdkprov_rsa_pss_params_30_is_unrestricted(const VCPROV_RSA_PSS_PARAMS_30 *rsa_pss_params);
int dpdkprov_rsa_gen_set_params(void *genctx, const OSSL_PARAM params[]);
int dpdkprov_rsa_gencb(int p, int n, BN_GENCB *cb);
int dpdkprov_rsa_pss_params_30_maskgenhashalg(const VCPROV_RSA_PSS_PARAMS_30 *rsa_pss_params);
int dpdkprov_rsa_pss_params_30_saltlen(const VCPROV_RSA_PSS_PARAMS_30 *rsa_pss_params);
int dpdkprov_rsa_set0_factors(VCPROV_RSA* r, BIGNUM *p, BIGNUM *q);
int dpdkprov_rsa_set0_crt_params(VCPROV_RSA* r, BIGNUM *dmp1, BIGNUM *dmq1, BIGNUM*iqmp);
const OSSL_PARAM  *dpdkprov_rsa_imexport_types(int selection);
int rsa_generate_swkey(VCPROV_RSA* rsa, int nbits, BIGNUM *efixed, BN_GENCB *cb);

#endif // VCPROV_GUEST_FE_RSA_KEYMGMT_UTILS_H
