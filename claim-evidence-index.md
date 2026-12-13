# Claim-to-evidence index

Every substantive claim in README.md, docs/source-inventory.md,
and docs/findings-remediation.md maps to a runnable check, an
unedited output line, or a pinned source line. Pins: postfiatd
`0085a1ff885d6a446369cf73a4430f75af22be55`; liboqs 0.16.0 commit
`5a1a854b0dc9f2141bdc771c555ee60c37950183`; NIST FIPS 203.

| # | Claim | Evidence |
| --- | --- | --- |
| C1 | Pinned postfiatd has no ML-KEM/Kyber code | `outputs/inventory.log`: `mlkem_term_hits: 0`, `mlkem_term_present: NO`; rerun `scripts/inventory.py <checkout>` |
| C2 | No lattice/PQ code of any kind in pinned tree | `outputs/inventory.log`: `lattice_term_hits: 0`, `lattice_term_present: NO` |
| C3 | The 9 `encapsulat*` hits are English prose, not KEM ops | `outputs/inventory.log` hit lines, e.g. `docs/consensus.md:394`, `include/xrpl/ledger/CachedView.h:177` |
| C4 | KeyType is secp256k1/ed25519 only | `include/xrpl/protocol/KeyType.h:28-31` in pinned tree; `keytype_enum` block in `outputs/inventory.log` |
| C5 | Public-key type inferred from 33-byte slice + prefix | `src/libxrpl/protocol/PublicKey.cpp:224` `publicKeyType(Slice)`; decl `include/xrpl/protocol/PublicKey.h:230` |
| C6 | Verify/sign dispatch is secp256k1 + Ed25519 only | `outputs/inventory.log`: `verify_callsites: 3`, `sign_callsites: 3` with file:line |
| C7 | Secret erasure exists in secret-key/seed paths | `outputs/inventory.log`: `secret_erasure: 6`, e.g. `src/libxrpl/protocol/SecretKey.cpp:53` |
| C8 | Secret equality uses std::memcmp (not constant-time) | `include/xrpl/protocol/SecretKey.h:104`; `memcmp_equality: 7` in `outputs/inventory.log` |
| C9 | TLS is OpenSSL-context based, explicit cipher list, no renegotiation | `src/libxrpl/basics/make_SSLContext.cpp:365` and `:375`; `tls_context_setup: 6` in `outputs/inventory.log` |
| C10 | ML-KEM sizes match FIPS 203 Table 3 (800/1632/768, 1184/2400/1088, 1568/3168/1568, ss 32) | `sizes_bytes:` + `sizes_match_fips203_table3: YES` x3 in both negative-test logs; asserted in `scripts/mlkem_negative.c` |
| C11 | Valid baseline always agrees | `valid_baseline: trials=200 status_success=200 agree=200` x3 sets, both runs |
| C12 | Tampered ciphertext: no error oracle, secret diverges, rejection deterministic | `tampered_ciphertext: trials=1200 status_success=1200 diverged=1200 deterministic_repeat=1200` x3 sets, both runs; positions/masks on `tamper_positions_bytes:` line |
| C13 | Divergent-secret byte distance ~31.87/32 mean | `tampered_secret_diff_bytes: mean=31.862..31.885 min=29..30 max=32 of=32` across sets/runs (counts over random keys) |
| C14 | Wrong key: implicit rejection, deterministic | `wrong_key: trials=100 status_success=100 diverged=100 deterministic_repeat=100` x3, both runs |
| C15 | Constant (zero/0xff) ciphertext: implicit rejection, deterministic | `constant_ciphertext: trials=100 status_success=100 diverged=100 deterministic_repeat=100` x3, both runs |
| C16 | dk_PKE tamper -> implicit rejection | `tampered_secret_key_dk_pke: position_byte=0 trials=50 status_success=50 diverged=50` x3, both runs |
| C17 | ek / H(ek) tamper -> ERROR status (key hash check, FIPS 203 sec. 7.3) | `tampered_secret_key_ek: ... status_success=0`, `tampered_secret_key_h_ek: ... status_success=0` x3, both runs |
| C18 | z tamper: valid ct still agrees; rejection value changes with z | `tampered_secret_key_z: ... status_success=50 diverged=0`; `z_tamper_changes_rejection_value: trials=50 changed=50` x3, both runs |
| C19 | Caller length gate rejects all wrong lengths, passes exact | `length_gate: cases=10 rejected_before_library=10 exact_length_accepted=YES exact_length_agrees=YES` x3, both runs; gate is `decaps_checked` in `scripts/mlkem_negative.c` |
| C20 | liboqs decaps API takes no length arguments | `OQS_KEM_decaps(const OQS_KEM*, uint8_t*, const uint8_t*, const uint8_t*)` in liboqs 0.16.0 `include/oqs/kem.h` at pinned commit |
| C21 | Derandomized keypair/encaps repeatable; decaps agrees | `derand_identical: pk=YES ct=YES ss=YES decaps_agrees=YES` x3; hash prefixes on `derand_repeatable:` lines identical across both runs (e.g. ML-KEM-768 pk `cd2a7e0e66c1cb09`) |
| C22 | No secret material printed | Harness prints counts and SHA-256 hash prefixes only (`scripts/mlkem_negative.c`); logs contain no key/secret bytes |
| C23 | Without liboqs, runner reports UNMEASURED and exits 2 | `scripts/run_negative.py`; exercised in `fresh-clone-repro.md` and CI |
| C24 | Pack digests are full 64-hex SHA-256 and verify | `scripts/verify_digests.py` -> `DIGESTS: OK`; `SHA256SUMS`, `manifest.json` |
| C25 | FIPS 203 contract: Decaps Alg. 21, implicit rejection Alg. 18, sizes Table 3, key checks sec. 7.2-7.3 | NIST FIPS 203 (primary specification source) |
| C26 | liboqs not recommended for production by upstream | liboqs README at pinned commit `5a1a854b0dc9f2141bdc771c555ee60c37950183` |
| C27 | Constant-time behaviour, ACVP conformance, OpenSSL hybrid-group availability, performance | UNMEASURED - explicitly not claimed (docs/findings-remediation.md) |
