#include <assert.h>
#include <openssl/rsa.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/types.h>

static EVP_PKEY *generate_rsa2048_key(void) {
  EVP_PKEY_CTX *kctx = NULL;
  EVP_PKEY *pkey = NULL;

  kctx = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
  if (kctx == NULL)
    return NULL;
  if (EVP_PKEY_keygen_init(kctx) <= 0)
    goto cleanup;
  if (EVP_PKEY_CTX_set_rsa_keygen_bits(kctx, 2048) <= 0)
    goto cleanup;
  if (EVP_PKEY_keygen(kctx, &pkey) <= 0)
    goto cleanup;

cleanup:
  EVP_PKEY_CTX_free(kctx);
  return pkey;
}

int main(int argc, char **argv) {
  (void)argc;
  (void)argv;
  int ret;
  EVP_PKEY *privkey = generate_rsa2048_key();
  assert(privkey && "failed to generate rsa2048 private key");
  EVP_PKEY *pubkey = EVP_PKEY_dup(privkey);
  assert(pubkey && "failed to duplicate public key object");

  // prepare plaintext
  const unsigned char plaintext[] = "Hello dpdkprov Provider";
  printf("original plain text:\n");
  printf("%s\n", plaintext);
  size_t plaintext_len = sizeof(plaintext) - 1;

  // load provider
  OSSL_PROVIDER *prov_dpdkprov = OSSL_PROVIDER_load(NULL, "dpdkprov");
  assert(prov_dpdkprov && "failed to load prov_dpdkprov");
  printf("loaded dpdkprov provider\n");

  // create sign ctx
  // BUG: providing privkey here, even for encrypt
  EVP_PKEY_CTX *sign_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, privkey, "provider=dpdkprov");
  assert(sign_ctx && "failed to create signing context");
  ret = EVP_PKEY_sign_init(sign_ctx);
  assert(ret > 0 && "EVP_PKEY_sign_init failed");

  // set padding mode
  ret = EVP_PKEY_CTX_set_rsa_padding(sign_ctx, RSA_PKCS1_PADDING);
  assert(ret > 0 && "failed to set RSA padding to PKCS#1 v1.5");

  ret = EVP_PKEY_CTX_set_signature_md(sign_ctx, EVP_sha256());
  assert(ret > 0 && "failed to set SHA256 digest for signing");

  size_t sig_len = 2048 / 8;
  unsigned char *signature = malloc(sig_len);
  assert(signature && "failed to allocate memory for signature");
  ret = EVP_PKEY_sign(sign_ctx, signature, &sig_len, plaintext, plaintext_len);
  assert(ret > 0 && "failed to sign");
  printf("RSA sign success, signature length: %zu\n", sig_len);

  // verify
  EVP_PKEY_CTX *verify_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pubkey, "provider=dpdkprov");
  assert(verify_ctx && "failed to create verification context");
  ret = EVP_PKEY_verify_init(verify_ctx);
  assert(ret > 0 && "EVP_PKEY_verify_init failed");
  ret = EVP_PKEY_CTX_set_rsa_padding(verify_ctx, RSA_PKCS1_PADDING);
  assert(ret > 0 && "failed to set RSA padding for verification");
  ret = EVP_PKEY_CTX_set_signature_md(verify_ctx, EVP_sha256());
  assert(ret > 0 &&"failed to set SHA256 digest for verification");

  ret = EVP_PKEY_verify(verify_ctx, signature, sig_len, plaintext, plaintext_len);
  if (ret == 1) {
    printf("signature verification success\n");
  } else if (ret == 0) {
    fprintf(stderr, "signature verify failed (signature invalid)\n");
    assert(0);
  } else {
    fprintf(stderr, "verify error\n");
    assert(0);
  }


  // cleanup
  free(signature);
  EVP_PKEY_CTX_free(sign_ctx);
  EVP_PKEY_CTX_free(verify_ctx);
  EVP_PKEY_free(pubkey);
  EVP_PKEY_free(privkey);
  OSSL_PROVIDER_unload(prov_dpdkprov);
  return 0;
}
