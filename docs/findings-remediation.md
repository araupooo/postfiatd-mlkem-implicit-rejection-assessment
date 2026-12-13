# Findings and remediation

Severity is assessed for a hypothetical ML-KEM integration into
the pinned postfiatd tree
(`0085a1ff885d6a446369cf73a4430f75af22be55`), which today contains
no ML-KEM code. Measurements are against candidate liboqs 0.16.0
(commit `5a1a854b0dc9f2141bdc771c555ee60c37950183`); unedited logs
in `outputs/negative-tests.log` and `outputs/negative-tests-run2.log`
(two full runs, identical verdict counts). Specification source:
NIST FIPS 203.

## F1 - HIGH - No ML-KEM exists in the pinned tree; integration is a protocol change

Evidence: `mlkem_term_hits: 0`, `lattice_term_hits: 0`
(`outputs/inventory.log`); `KeyType` is secp256k1/ed25519 only
(`include/xrpl/protocol/KeyType.h:28`). The 9 `encapsulat*` hits
are English prose. Any claim of post-quantum key establishment in
this tree would be false today.

Remediation: treat ML-KEM as new protocol surface - new key-type
tag (the 33-byte `publicKeyType` inference at
`src/libxrpl/protocol/PublicKey.cpp:224` cannot parse 800-1568
byte encapsulation keys), wire-format versioning, and the
negative-test contract in this pack as acceptance criteria.

## F2 - HIGH - The candidate C API takes no lengths; wrong-length input is the caller's problem

Evidence: `OQS_KEM_decaps(kem, ss, ct, sk)` has no ciphertext or
key length parameter. Calling it with a truncated buffer is
out-of-bounds read (undefined behaviour), not a clean error. The
harness therefore never does so; its caller-side gate rejected
10/10 wrong lengths per parameter set (0, 1, len-1, len+1, 2*len
for both ciphertext and secret key) and passed exact length:
`length_gate: cases=10 rejected_before_library=10
exact_length_accepted=YES exact_length_agrees=YES`.

Remediation: length-gate at every parse boundary before the
library call (pattern: `decaps_checked` in
`scripts/mlkem_negative.c`), and fuzz the parser, not the KEM.
Oversized input must be rejected, not truncated-and-decapsulated:
truncation would silently convert one ciphertext into another
and still return SUCCESS via implicit rejection.

## F3 - MEDIUM - Implicit rejection works as specified; the risk is an application-level oracle

Evidence, per parameter set, fresh keys per trial: tampered
ciphertext 1,200/1,200 SUCCESS + diverged + deterministic;
wrong key 100/100; constant ciphertext 100/100; divergent-secret
byte distance mean 31.862-31.885 of 32 across both runs and all
sets (expected 31.875 for independent uniform secrets). This is
exactly FIPS 203 Algorithm 18 behaviour: no error oracle, and
the rejection value is a deterministic function of (z, c).

Remediation: integration code must not reintroduce an oracle -
no distinct log line, metric, retry, or connection teardown for
"bad" ciphertexts, because decapsulation cannot distinguish
them. Confirmation (KDF + MAC/AEAD) failure is the only signal,
and it must be uniform for tampered-ciphertext, wrong-key, and
any other mismatch. Deterministic rejection also means replaying
the same tampered ciphertext always yields the same wrong secret:
rate-limiting or caching must not key on the derived secret.

## F4 - MEDIUM - One error IS signalled: corrupt decapsulation key (ek/H(ek) hash check)

Evidence: flipping one byte in ek (position len/2) or in H(ek)
(position len-33) gave `status_success=0` of 50 per set, while
flipping dk_PKE gave implicit rejection (50/50 SUCCESS +
diverged) and flipping z gave SUCCESS + agreement on valid
ciphertexts (50/50) with a changed rejection value under
tampered ciphertext (50/50). This matches the FIPS 203 section
7.3 decapsulation-key check.

Remediation: validate the decapsulation key once at load; treat
this error as local key corruption. Never let a peer trigger or
observe it (e.g. by supplying a key), and never confuse it with
ciphertext rejection in logs or metrics - it is the only
distinguishable failure and therefore the only oracle-shaped one.

## F5 - MEDIUM - liboqs is a candidate, not a production endorsement

Evidence: liboqs upstream states the library is not recommended
for production use. Sizes match FIPS 203 Table 3 exactly for all
three sets (`sizes_match_fips203_table3: YES`), and derandomized
keypair/encaps is repeatable (identical pk/ct/shared-secret hash
prefixes across both runs, e.g. ML-KEM-768 pk prefix
`cd2a7e0e66c1cb09`), but conformance beyond these checks
(ACVP vectors, constant-time behaviour) is UNMEASURED here.

Remediation: before production use, either adopt a
production-supported ML-KEM implementation (e.g. via the TLS
stack for transport, F6) or commission the missing validation;
keep this pack's harness as the behavioural acceptance test for
whichever implementation is chosen - it only assumes the
FIPS 203 contract, not liboqs internals.

## F6 - LOW - Transport integration point is the TLS context, and secret-handling patterns need care

Evidence: TLS is OpenSSL-context based
(`src/libxrpl/basics/make_SSLContext.cpp:365` cipher list, `:375`
no renegotiation) with no hybrid group configured in-tree;
secret erasure exists (`src/libxrpl/protocol/SecretKey.cpp:53`)
but secret equality uses `std::memcmp`
(`include/xrpl/protocol/SecretKey.h:104`, not constant-time).

Remediation: for peer transport, prefer a hybrid TLS group
(X25519MLKEM768) inside the TLS stack over hand-rolled
decapsulation; erase decapsulation keys including z and all
shared secrets with `secure_erase`; use constant-time comparison
for any derived-key/MAC check. Constant-time behaviour of the
candidate decapsulation itself is UNMEASURED in this pack.

## UNMEASURED (explicitly not claimed)

- Constant-time / timing side-channel behaviour of decapsulation.
- ACVP known-answer conformance beyond derandomized repeatability.
- Whether the linked OpenSSL in any given build offers hybrid
  ML-KEM groups.
- Performance (this pack is a correctness/negative-test pack;
  no timings are reported).
