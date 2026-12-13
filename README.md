# ML-KEM implicit-rejection and decapsulation-failure assessment

Deterministic negative tests for ML-KEM-512/768/1024 (FIPS 203)
implicit rejection, plus a source inventory of ML-KEM/Kyber code
paths in a pinned postfiatd tree and integration guidance grounded
in that inventory.

## Headline result

Pinned postfiatd `0085a1ff885d6a446369cf73a4430f75af22be55`
contains **no ML-KEM/Kyber code at all** (0 term hits; the only
"encapsulat*" hits are the English word "encapsulates" in comments
and docs). `KeyType` has exactly two values, `secp256k1` and
`ed25519`. There is therefore no in-tree decapsulation path to
test: the harness characterises liboqs 0.16.0, the candidate
integration library an ML-KEM integration would call, and the
findings state what an integration must add around it. This is
labelled as candidate-library measurement throughout, never as
daemon behaviour.

## What the harness proves (per parameter set, fresh keys per trial)

- Valid baseline: 200/200 encaps/decaps agreements.
- Tampered ciphertext (6 positions x 2 bit masks x 100 trials =
  1,200): status SUCCESS 1,200/1,200 (no error oracle), shared
  secret diverged 1,200/1,200, rejection deterministic on repeat
  1,200/1,200. Divergent-secret byte distance: mean ~31.87-31.89
  of 32 bytes (counts/rates over random keys, not fixed values).
- Wrong secret key (100): SUCCESS + diverged + deterministic,
  100/100 each.
- Constant ciphertexts, all-zero and all-0xff (100): same,
  100/100 each.
- Tampered secret key, one byte per FIPS 203 component (50 each):
  dk_PKE -> implicit rejection; ek or H(ek) -> ERROR status
  (decapsulation-key hash check, the one signalled failure, and
  it is about the key, not the ciphertext); z -> valid ciphertext
  still agrees, but the rejection value changes with z (50/50).
- Truncated/oversized inputs: the liboqs C API takes no length
  arguments, so a caller-side length gate is exercised instead:
  10/10 wrong lengths (0, 1, len-1, len+1, 2*len for ciphertext
  and secret key) rejected before the library is touched; exact
  length passes and agrees.
- Derandomized keypair/encaps with fixed seeds is repeatable
  (identical pk/ct/shared secret; only SHA-256 hash prefixes of
  each are printed, never secret material).

Two full runs are committed unedited (`outputs/negative-tests.log`,
`outputs/negative-tests-run2.log`); verdict counts are identical,
divergence means differ in the third decimal as expected for
random keys.

## Layout

- `scripts/mlkem_negative.c` - the negative-test harness (C, liboqs).
- `scripts/run_negative.py` - compile + run; prints UNMEASURED and
  exits 2 if no liboqs build is present (never fabricates results).
- `scripts/inventory.py` - deterministic postfiatd source inventory.
- `scripts/verify_digests.py` - verify `SHA256SUMS` (full 64-hex).
- `docs/source-inventory.md` - pinned-tree inventory with file:line.
- `docs/findings-remediation.md` - severity-ranked findings.
- `claim-evidence-index.md` - every claim mapped to a runnable
  check, an unedited output line, or a pinned source line.
- `outputs/` - unedited run logs.
- `manifest.json`, `SHA256SUMS` - full SHA-256 digests of pack files.
- `fresh-clone-repro.md` - clean-copy reproduction transcript.

## Pins

- postfiatd: `0085a1ff885d6a446369cf73a4430f75af22be55`
  (https://github.com/postfiatorg/postfiatd)
- Candidate library: liboqs 0.16.0, commit
  `5a1a854b0dc9f2141bdc771c555ee60c37950183`
  (https://github.com/open-quantum-safe/liboqs)
- Specification: NIST FIPS 203, Module-Lattice-Based Key-
  Encapsulation Mechanism Standard (ML-KEM.Decaps is Algorithm 21;
  implicit rejection is in Algorithm 18; key/ciphertext sizes are
  Table 3; input checks are sections 7.2-7.3).

## Reproduce

```sh
# inventory (stdlib only, needs a checkout of the pinned commit)
python3 scripts/inventory.py <postfiatd-checkout>

# negative tests: build pinned liboqs (minimal KEM build), then run
git clone --depth 1 --branch 0.16.0 \
  https://github.com/open-quantum-safe/liboqs scripts/vendor/liboqs
cmake -S scripts/vendor/liboqs -B scripts/vendor/liboqs/build \
  -DOQS_MINIMAL_BUILD="KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024" \
  -DCMAKE_BUILD_TYPE=Release
cmake --build scripts/vendor/liboqs/build -j4
python3 scripts/run_negative.py        # full run
python3 scripts/run_negative.py 10     # smoke run (CI scale)

# digests
python3 scripts/verify_digests.py
```

Without a liboqs build, `run_negative.py` prints UNMEASURED with
the exact missing dependency and exits 2.

## Caveats

- liboqs upstream states it is not recommended for production use;
  it is assessed here as a candidate, not endorsed as the choice.
- Constant-time behaviour of decapsulation is UNMEASURED in this
  pack (no timing side-channel measurement was performed).
- Divergence statistics are counts/rates over freshly generated
  keys; they are not known-answer values. The derandomized
  hash prefixes are the only byte-exact reproducible values.
