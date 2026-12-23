#ifndef GW_SEKEY_H
#define GW_SEKEY_H

#include <stdint.h>

// Secure-Enclave P-256 key helpers. All return 0 on success, nonzero on error;
// on error *err is set to a malloc'd message. On success the output buffers are
// malloc'd. Free any returned pointer with gw_sekey_free.

// Generate-or-load a Secure Enclave P-256 private key identified by `tag`, in
// the keychain access group `access_group` (pass "" for the default group).
// Outputs the public key as an X9.63 uncompressed point (0x04 || X || Y).
int gw_sekey_ensure(const char *tag, const char *access_group,
                    uint8_t **pub, int *pub_len, char **err);

// Sign a SHA-256 digest with the SE key, producing an ASN.1 DER ECDSA signature.
int gw_sekey_sign(const char *tag, const char *access_group,
                  const uint8_t *digest, int digest_len,
                  uint8_t **sig, int *sig_len, char **err);

void gw_sekey_free(void *p);

#endif /* GW_SEKEY_H */
