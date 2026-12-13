# Source inventory: ML-KEM/Kyber in pinned postfiatd

Pinned commit: `0085a1ff885d6a446369cf73a4430f75af22be55`.
Method: `scripts/inventory.py <checkout>` runs `git grep` over the
tracked tree; output is sorted and byte-identical for this commit.
Unedited output: `outputs/inventory.log`.

## ML-KEM code paths: none present

| Search (case-insensitive, whole tracked tree) | Hits |
| --- | --- |
| `ml-?kem\|kyber` | 0 |
| `ml-?dsa\|dilithium\|ml-?kem\|kyber\|liboqs\|sphincs\|falcon\|slh-dsa\|post.?quantum` | 0 |
| `encapsulat\|decapsulat\|key.?encapsulation` | 9, all false positives |

The 9 `encapsulat*` hits are the English word "encapsulates /
encapsulation" in prose, e.g. `docs/consensus.md:394`,
`include/xrpl/ledger/CachedView.h:177`,
`src/xrpld/consensus/ConsensusTypes.h:272`. None is a KEM
operation. There is no key generation, encapsulation,
decapsulation, hybrid combiner, wallet integration, or transport
integration for ML-KEM/Kyber anywhere in the pinned tree.

Consequence: every decapsulation behaviour measured in this pack
is candidate-library (liboqs 0.16.0) behaviour. Nothing here
describes code running in the daemon today, and adding ML-KEM is
a protocol/library change, not a configuration change.

## What exists instead (integration-relevant call sites)

Key types - exactly two, both classical signature schemes:

```
include/xrpl/protocol/KeyType.h:28:enum class KeyType {
include/xrpl/protocol/KeyType.h-29-    secp256k1 = 0,
include/xrpl/protocol/KeyType.h-30-    ed25519 = 1,
include/xrpl/protocol/KeyType.h-31-};
```

Public-key type is inferred from a 33-byte slice and a prefix byte
(`src/libxrpl/protocol/PublicKey.cpp:224` `publicKeyType(Slice)`,
declared `include/xrpl/protocol/PublicKey.h:230`). An ML-KEM
encapsulation key is 800/1184/1568 bytes and carries no such
prefix convention, so this dispatch cannot be reused for KEM keys;
a new key-type tag and length table are required.

Verify/sign call sites (the only asymmetric-crypto dispatch):

- `src/libxrpl/protocol/PublicKey.cpp:275` `secp256k1_ecdsa_verify(`
- `src/libxrpl/protocol/PublicKey.cpp:281` `secp256k1_ecdsa_verify(`
- `src/libxrpl/protocol/PublicKey.cpp:311` `ed25519_sign_open(`
- `src/libxrpl/protocol/SecretKey.cpp:237` `secp256k1_ecdsa_sign(`
- `src/libxrpl/protocol/SecretKey.cpp:265` `ed25519_sign(`
- `src/libxrpl/protocol/SecretKey.cpp:275` `secp256k1_ecdsa_sign(`

Secret erasure exists and is used in the secret-key/seed paths
(6 hits), e.g. `src/libxrpl/protocol/SecretKey.cpp:53`
`secure_erase(buf_, sizeof(buf_));` and
`src/libxrpl/protocol/Seed.cpp:46`. An ML-KEM decapsulation key
(1632/2400/3168 bytes) and shared secrets must go through the
same erasure discipline; note the rejection value z is part of
the decapsulation key and is secret.

Equality on secret-bearing types uses `std::memcmp`
(`include/xrpl/protocol/SecretKey.h:104`), which is not
constant-time. For ML-KEM this matters at exactly one place: the
re-encryption comparison inside decapsulation must be
constant-time (that is inside the library), and any application
comparison of derived keys/MACs must not copy the memcmp pattern.

Transport TLS is OpenSSL-context based with an explicit cipher
list and no renegotiation:

- `src/libxrpl/basics/make_SSLContext.cpp:241`
  `SSL_CTX_use_certificate(ctx, defaultCert)`
- `src/libxrpl/basics/make_SSLContext.cpp:365`
  `SSL_CTX_set_cipher_list(c->native_handle(), cipherList.c_str())`
- `src/libxrpl/basics/make_SSLContext.cpp:375`
  `SSL_CTX_set_options(c->native_handle(), SSL_OP_NO_RENEGOTIATION)`

No hybrid key-exchange group (e.g. X25519MLKEM768) is configured
in the pinned tree; whether the linked OpenSSL provides one is a
build-environment property, UNMEASURED here. If ML-KEM is wanted
for transport, the TLS stack - not hand-rolled decapsulation in
the daemon - is the integration point, and implicit rejection is
then handled inside the TLS handshake (a tampered key share
yields a mismatched secret and a handshake failure at the
Finished MAC, never a decapsulation error to log or branch on).

## Integration guidance grounded in the above

1. Add a KEM key type beside `KeyType`
   (`include/xrpl/protocol/KeyType.h:28`); do not overload the
   33-byte `publicKeyType` inference
   (`src/libxrpl/protocol/PublicKey.cpp:224`). ML-KEM-768
   (1184-byte ek, 1088-byte ciphertext) is the FIPS 203 default
   parameter set to target first.
2. Length-gate every ciphertext and decapsulation key before
   calling the library: the liboqs C API takes no length
   arguments (see findings F2), and the daemon's Slice-based
   parsing makes wrong-length input the realistic attack.
   `decaps_checked` in `scripts/mlkem_negative.c` is the pattern,
   exercised at 10 wrong lengths per parameter set.
3. Never branch on decapsulation "failure" for a well-formed
   ciphertext: there is none (1,200/1,200 tampered ciphertexts
   returned SUCCESS with a divergent secret). Feed the output
   secret into the same KDF/MAC confirmation as a valid one and
   let confirmation fail uniformly; do not log, count, or
   rate-limit "decapsulation failures" separately, or the
   implicit-rejection design is defeated by an application-level
   oracle.
4. The one signalled error is a corrupt decapsulation key
   (ek/H(ek) hash check, FIPS 203 section 7.3): treat it as
   local key corruption at load time, validate once when the key
   is loaded, and never expose it to a peer.
5. Erase decapsulation keys (including z) and shared secrets with
   the existing `secure_erase` discipline
   (`src/libxrpl/protocol/SecretKey.cpp:53`); do not compare
   secrets with the `std::memcmp` pattern
   (`include/xrpl/protocol/SecretKey.h:104`).
6. For hybrid use, combine the ML-KEM shared secret with the
   classical secret through a KDF that binds both ciphertexts/
   transcripts; a tampered ML-KEM ciphertext must degrade to
   "classical-only security via a wrong combined secret", never
   to an error path that skips the classical half.
