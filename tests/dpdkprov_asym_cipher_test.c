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

    // fetch cipher
    EVP_PKEY_CTX *enc_ctx =
      EVP_PKEY_CTX_new_from_pkey(NULL, pubkey, "provider=dpdkprov");
  assert(enc_ctx && "failed to new encrytion context");
  ret = EVP_PKEY_encrypt_init(enc_ctx);
  assert(ret > 0 && "failed to init encrytion context");
    ret = EVP_PKEY_CTX_set_rsa_padding(enc_ctx, RSA_PKCS1_PADDING);
    assert(ret > 0 && "failed to set RSA PKCS1 padding for encryption");

  // padding
  size_t ciphertext_len = 2048 / 8;
  // ret = EVP_PKEY_encrypt(enc_ctx, NULL, &ciphertext_len, plaintext,
  //                        plaintext_len);
  // assert(ret > 0 && "failed to get ciphertext length");
  unsigned char *ciphertext = malloc(ciphertext_len);
  assert(ciphertext && "failed to malloc for ciphertext");

  // encrypt
  ret = EVP_PKEY_encrypt(enc_ctx, ciphertext, &ciphertext_len, plaintext,
                         plaintext_len);
  assert(ret > 0 && "failed to encrypt");
  printf("RSA encryption successful, ciphertext len = %zu\n", ciphertext_len);

  // create decrypt ctx
  EVP_PKEY_CTX *dec_ctx =
      EVP_PKEY_CTX_new_from_pkey(NULL, privkey, "provider=dpdkprov");
  assert(dec_ctx && "failed to create decypt context");
  ret = EVP_PKEY_decrypt_init(dec_ctx);
  assert(ret > 0 && "EVP_PKEY_decrypt_init failed");
  ret = EVP_PKEY_CTX_set_rsa_padding(dec_ctx, RSA_PKCS1_PADDING);
  assert(ret > 0 && "failed to set RSA PKCS1 padding for decryption");

  // decrypt
  size_t decrypted_len = 2048 / 8;
  // ret = EVP_PKEY_decrypt(dec_ctx, NULL, &decrypted_len, ciphertext,
  //                        ciphertext_len);
  // assert(ret > 0 && "failed to get decrypted length");
  unsigned char *decrypted = malloc(decrypted_len);
  assert(decrypted && "failed to malloc for decrypted");
  ret = EVP_PKEY_decrypt(dec_ctx, decrypted, &decrypted_len, ciphertext,
                         ciphertext_len);
  assert(ret > 0 && "EVP_PKEY_decrypt failed");
  printf("RSA decryption successful, decrypted_len = %zu\n", decrypted_len);

  // output
  printf("decrypted text:\n%.*s\n", (int)decrypted_len, decrypted);
    assert(decrypted_len == plaintext_len && "decrypted length mismatch");
    assert(memcmp(decrypted, plaintext, plaintext_len) == 0 &&
      "decrypted plaintext mismatch");

  // cleanup
  free(ciphertext);
  free(decrypted);
  EVP_PKEY_CTX_free(enc_ctx);
  EVP_PKEY_CTX_free(dec_ctx);
  EVP_PKEY_free(pubkey);
  EVP_PKEY_free(privkey);
  OSSL_PROVIDER_unload(prov_dpdkprov);
  return 0;
}
