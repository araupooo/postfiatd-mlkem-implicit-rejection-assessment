# Postfiatd ML-KEM Implicit-Rejection Assessment Pack

Pinned-commit assessment of every ML-KEM/Kyber key-generation,
encapsulation, decapsulation, hybrid, wallet, and transport path in
postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`, with a
deterministic FIPS 203 harness covering valid decapsulation,
implicit rejection with no explicit rejection signal, malformed lengths, and
tampered-ciphertext determinism.

**Verdict.** No ML-KEM/Kyber path is identified at the pinned commit:
zero hits for `ml-kem`/`mlkem`/`kyber`/`fips-203` across all 1,783
files (28,175,502 bytes), every surface searched and marked ABSENT
per integration point. The key-establishment surface that exists is
classical: secp256k1/ed25519 keys, OpenSSL 1.1.1w TLS with no
configured groups, secp256k1 node identity.

**Harness.** 336 deterministic cases, 0 failures: 240 NIST ACVP
KAT cases (75 keyGen, 75 encaps, 30 decaps, 60 key checks) plus 96
seeded cases (keygen determinism, valid round-trip, implicit
rejection under bit flips at 7 positions per parameter set,
tamper determinism, malformed lengths, section 7.2 modulus check,
section 7.3 hash check) across ML-KEM-512/768/1024. Every fixture
prints its full SHA-256 in the unedited log.

## Contents

- `assessment-report.md` — verdict, classical surface, harness
  results, integration delta, boundary; claims M1-M13.
- `mlkem-path-inventory.md` — generated per-pattern and per-surface
  search results, per-integration-point verdicts, resolved
  near-miss hits, classical surface with permalinks.
- `claim-evidence-index.md` — every claim mapped to a runnable
  check or pinned source permalink.
- `PERMALINKS.md` — pinned source permalinks and pack-file templates.
- `fresh-clone-repro.md` — clean-checkout reproduction.
- `scripts/extract_inventory.py` — whole-tree inventory extractor
  (stdlib only).
- `scripts/mlkem.py` — FIPS 203 ML-KEM-512/768/1024 model.
- `scripts/mlkem_harness.py` — ACVP KAT + seeded harness.
- `scripts/kat_vectors/` — NIST ACVP ML-KEM FIPS203 vectors.
- `scripts/run_all.sh` — suite driver with digest verification and
  tamper negative tests.
- `scripts/outputs/` — unedited logs, `inventory.json`, `SHA256SUMS`.
- `.github/workflows/ci.yml` — assess + pages jobs.

## Reproduce

```sh
cd scripts
sh run_all.sh --verify-digests
```

Expected: exit 0, final line `run_all: ALL HARNESSES PASSED`.
Committed deterministic outputs are verified against `SHA256SUMS`
before any regeneration; the pinned postfiatd commit is cloned
shallow by SHA (or taken from `$POSTFIATD_SOURCE`), the inventory is
regenerated from pinned git objects and must diff empty against the
committed file, and tampered outputs are proven to fail
verification.

## Boundary

The harness is a FIPS 203 specification model in pure Python; since
no ML-KEM path is identified in the pinned tree, it does not
execute postfiatd code. It is not constant-time and makes no side-channel or
decapsulation-failure-rate claim. See `assessment-report.md`
section 5.
