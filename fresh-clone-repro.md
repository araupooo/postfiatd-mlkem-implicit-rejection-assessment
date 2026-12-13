# Fresh-copy reproduction transcript

Performed 2026-12-13 from a clean copy of this pack in a separate
directory (no vendor/ build inside the copy). The inventory step
used a checkout of postfiatd at the pinned commit
`0085a1ff885d6a446369cf73a4430f75af22be55`; the smoke run used an
existing liboqs 0.16.0 build (commit
`5a1a854b0dc9f2141bdc771c555ee60c37950183`) via `LIBOQS_BUILD`.
CI (`.github/workflows/ci.yml`) performs the same steps on a
clean ubuntu-24.04 runner, building pinned liboqs itself.

```
$ python3 scripts/verify_digests.py
digests_ok: 13 digests_bad: 0
DIGESTS: OK
exit=0

$ python3 scripts/inventory.py <postfiatd@0085a1f> | diff outputs/inventory.log -
inventory diff: identical (exit 0)

$ LIBOQS_BUILD=<liboqs-0.16.0-build> python3 scripts/run_negative.py 10
exit=0
parameter_set: ML-KEM-512
valid_baseline: trials=20 status_success=20 agree=20
tampered_ciphertext: trials=120 status_success=120 diverged=120 deterministic_repeat=120
wrong_key: trials=10 status_success=10 diverged=10 deterministic_repeat=10
length_gate: cases=10 rejected_before_library=10 exact_length_accepted=YES exact_length_agrees=YES
derand_identical: pk=YES ct=YES ss=YES decaps_agrees=YES
parameter_set: ML-KEM-768
valid_baseline: trials=20 status_success=20 agree=20
tampered_ciphertext: trials=120 status_success=120 diverged=120 deterministic_repeat=120
wrong_key: trials=10 status_success=10 diverged=10 deterministic_repeat=10
length_gate: cases=10 rejected_before_library=10 exact_length_accepted=YES exact_length_agrees=YES
derand_identical: pk=YES ct=YES ss=YES decaps_agrees=YES
parameter_set: ML-KEM-1024
valid_baseline: trials=20 status_success=20 agree=20
tampered_ciphertext: trials=120 status_success=120 diverged=120 deterministic_repeat=120
wrong_key: trials=10 status_success=10 diverged=10 deterministic_repeat=10
length_gate: cases=10 rejected_before_library=10 exact_length_accepted=YES exact_length_agrees=YES
derand_identical: pk=YES ct=YES ss=YES decaps_agrees=YES
ALL_CHECKS: OK
harness_exit_code: 0

$ python3 scripts/run_negative.py 10   # no liboqs build present
liboqs_build: absent
UNMEASURED: liboqs static library not found at vendor/liboqs/build/lib/liboqs.a (set LIBOQS_BUILD or build pinned liboqs 0.16.0; see README). No negative-test results are reported without the library.
exit=2
```

Notes:

- Verdict counts are deterministic and must match exactly at a
  given scale; divergence byte-distance means in full runs vary
  in the third decimal because keys are freshly generated.
- Derandomized hash prefixes (e.g. ML-KEM-768 pk
  `cd2a7e0e66c1cb09`) are byte-exact and must match on any build
  of the pinned liboqs.
