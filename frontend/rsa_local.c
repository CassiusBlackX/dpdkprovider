#include <openssl/bn.h>
#include <openssl/rsa.h>
#include <openssl/types.h>

#include <log.h>
#include <xxhash.h>

#include "provider.h"
#include "rsa.h"

static bool vc_bn_to_bin(const BIGNUM *bn, uint8_t *dst, size_t *dst_len) {
  int bn_len;

  if (bn == NULL || dst == NULL || dst_len == NULL) {
    return false;
  }

  bn_len = BN_num_bytes(bn);
  if (bn_len <= 0 || bn_len > RSA_MAX_KEY_SIZE_BYTES) {
    return false;
  }

  if (BN_bn2bin(bn, dst) != bn_len) {
    return false;
  }

  *dst_len = (size_t)bn_len;
  return true;
}

int dpdkprov_rsa_bits(const VCPROV_RSA *r) { return BN_num_bits(r->n); }

int dpdkprov_rsa_size(const VCPROV_RSA *r) { return BN_num_bytes(r->n); }

int dpdkprov_rsa_up_ref(VCPROV_RSA *r) {
  log_debug("%s", __func__);
  int i = 0;
  /* A refcount less than 2 indicates an unexpected state where the object
   * may not have been properly initialized or referenced. This check
   * ensures that the object is in a valid state before proceeding. */
  if (dpdkprov_up_ref(&r->referecens, &i) <= 0) {
    log_error("failed to up refcnt");
    return 0;
  }

  if (i < 2) {
    log_error("refcnt error");
    return 0;
  }
  return i > 1 ? 1 : 0;
}

void dpdkprov_rsa_free(VCPROV_RSA *r) {
  log_debug("%s", __func__);
  int i;
  if (r == NULL)
    return;

  dpdkprov_down_ref(&r->referecens, &i);
  if (i > 0)
    return;
  if (i < 0) {
    log_warn("refcnt error");
    return;
  }

  BN_clear_free(r->n);
  BN_clear_free(r->e);
  BN_clear_free(r->d);
  BN_clear_free(r->p);
  BN_clear_free(r->q);
  BN_clear_free(r->dmp1);
  BN_clear_free(r->dmq1);
  BN_clear_free(r->iqmp);

  OPENSSL_free(r);
}

int dpdkprov_rsa_test_flags(const VCPROV_RSA *r, int flags) {
  return r->flags & flags;
}

void dpdkprov_rsa_clear_flags(VCPROV_RSA *r, int flags) { r->flags &= ~flags; }

void dpdkprov_rsa_set_flags(VCPROV_RSA *r, int flags) { r->flags |= flags; }

const BIGNUM *dpdkprov_rsa_get0_n(const VCPROV_RSA *r) { return r->n; }

const BIGNUM *dpdkprov_rsa_get0_e(const VCPROV_RSA *r) { return r->e; }

const BIGNUM *dpdkprov_rsa_get0_d(const VCPROV_RSA *r) { return r->d; }

int dpdkprov_rsa_set0_factors(VCPROV_RSA *r, BIGNUM *p, BIGNUM *q) {
  log_debug("%s", __func__);
  /* If the fields p and q in r are NULL, the corresponding input
   * parameters MUST be non-NULL.
   */
  if ((r->p == NULL && p == NULL) || (r->q == NULL && q == NULL))
    return 0;

  if (p != NULL) {
    BN_clear_free(r->p);
    r->p = p;
    BN_set_flags(r->p, BN_FLG_CONSTTIME);
  }
  if (q != NULL) {
    BN_clear_free(r->q);
    r->q = q;
    BN_set_flags(r->q, BN_FLG_CONSTTIME);
  }
  r->dirty_cnt++;

  return 1;
}

int dpdkprov_rsa_set0_crt_params(VCPROV_RSA *r, BIGNUM *dmp1, BIGNUM *dmq1,
                                BIGNUM *iqmp) {
  log_debug("%s", __func__);
  /* If the fields dmp1, dmq1 and iqmp in r are NULL, the corresponding input
   * parameters MUST be non-NULL.
   */
  if ((r->dmp1 == NULL && dmp1 == NULL) || (r->dmq1 == NULL && dmq1 == NULL) ||
      (r->iqmp == NULL && iqmp == NULL))
    return 0;

  if (dmp1 != NULL) {
    BN_clear_free(r->dmp1);
    r->dmp1 = dmp1;
    BN_set_flags(r->dmp1, BN_FLG_CONSTTIME);
  }
  if (dmq1 != NULL) {
    BN_clear_free(r->dmq1);
    r->dmq1 = dmq1;
    BN_set_flags(r->dmq1, BN_FLG_CONSTTIME);
  }
  if (iqmp != NULL) {
    BN_clear_free(r->iqmp);
    r->iqmp = iqmp;
    BN_set_flags(r->iqmp, BN_FLG_CONSTTIME);
  }
  r->dirty_cnt++;

  return 1;
}

int dpdkprov_rsa_set0_key(VCPROV_RSA *r, BIGNUM *n, BIGNUM *e, BIGNUM *d) {
  log_debug("%s", __func__);
  /* If the fields n and e in r are NULL, the corresponding input
   * parameters MUST be non-NULL for n and e.  d may be
   * left NULL (in case only the public key is used).
   */
  if ((r->n == NULL && n == NULL) || (r->e == NULL && e == NULL)) {
    log_error("r->n == NULL: %d, n == NULL: %d, r->e == NULL: %d, e == NULL: %d", r->n==NULL, n==NULL, r->e==NULL, e==NULL);
    return 0;
  }

  if (n != NULL) {
    BN_free(r->n);
    r->n = n;
  }
  if (e != NULL) {
    BN_free(r->e);
    r->e = e;
  }
  if (d != NULL) {
    BN_clear_free(r->d);
    r->d = d;
    BN_set_flags(r->d, BN_FLG_CONSTTIME);
  }
  r->dirty_cnt++;

  return 1;
}

bool VC_RSA_to_rsa_data(const VCPROV_RSA* r, rsa_key_data *data) {
  log_debug("%s", __func__);
  if (!r || !data) {
    log_error("failed to malloc for rsa_data");
    return false;
  }

  memset(data, 0, sizeof(*data));

  if (r->n == NULL || r->e == NULL) {
    log_error("RSA key is missing required public components");
    return false;
  }

  if (!vc_bn_to_bin(r->n, data->n, &data->n_len)) {
    log_error("failed to convert N to binary");
    return false;
  }

  if (!vc_bn_to_bin(r->e, data->e, &data->e_len)) {
    log_error("failed to convert E to binary");
    return false;
  }

  if (r->d != NULL) {
    if (!vc_bn_to_bin(r->d, data->d, &data->d_len)) {
      log_error("failed to convert D to binary");
      return false;
    }
  } else {
    data->d_len = 0;
  }

  if (r->p != NULL || r->q != NULL || r->dmp1 != NULL || r->dmq1 != NULL ||
      r->iqmp != NULL) {
    if (r->p == NULL || r->q == NULL || r->dmp1 == NULL || r->dmq1 == NULL ||
        r->iqmp == NULL) {
      log_error("RSA key has incomplete QT private components");
      return false;
    }

    if (!vc_bn_to_bin(r->p, data->p, &data->p_len) ||
        !vc_bn_to_bin(r->q, data->q, &data->q_len) ||
        !vc_bn_to_bin(r->dmp1, data->dP, &data->dP_len) ||
        !vc_bn_to_bin(r->dmq1, data->dQ, &data->dQ_len) ||
        !vc_bn_to_bin(r->iqmp, data->qInv, &data->qInv_len)) {
      log_error("failed to convert QT private components");
      return false;
    }
    data->has_qt_private = 1;
  } else {
    data->has_qt_private = 0;
  }

  if (data->has_qt_private == 0 && r->d != NULL) {
    log_warn("RSA private key has no QT components; backend will use exponent fallback");
  }

  data->md5_val = XXH64(data, sizeof(*data), 0);
  if (data->md5_val == 0) {
    log_error("failed to hash rsa key data");
    return false;
  }

  return true;
}
