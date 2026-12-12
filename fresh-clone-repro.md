# Fresh-Clone Reproduction

From a clean checkout of this pack (no vendor directory, no cached
outputs):

```sh
git clone https://github.com/araupooo/postfiatd-mlkem-implicit-rejection-assessment
cd postfiatd-mlkem-implicit-rejection-assessment/scripts
sh run_all.sh --verify-digests
```

What happens, in order:

1. Committed deterministic outputs (`extract_inventory.log`,
   `mlkem_harness.log`, `inventory.json`,
   `../../mlkem-path-inventory.md`) are verified against
   `scripts/outputs/SHA256SUMS` before anything is regenerated.
   The manifest must list exactly those four entries with 64-hex
   digests; a shrunk manifest is rejected.
2. postfiatd is cloned shallow by pinned SHA
   `0085a1ff885d6a446369cf73a4430f75af22be55` into
   `scripts/vendor/postfiatd` (or `$POSTFIATD_SOURCE` is used if
   set; its HEAD must equal the pin and its tracked tree must be
   clean).
3. The whole pinned tree is extracted from git objects
   (`git archive`) and `extract_inventory.py` regenerates the
   inventory; the regenerated `mlkem-path-inventory.md` and
   `inventory.json` must diff empty against the committed files.
4. `mlkem_harness.py` reruns all 336 cases (240 ACVP KAT + 96
   seeded) and must print `mlkem_harness: ALL CHECKS PASSED`.
5. Digests are verified again after regeneration.
6. Negative tests: a tampered copy of the harness log must fail
   `sha256sum -c`, and a one-line shrunk manifest must be rejected
   by the completeness check.

Expected final line: `run_all: ALL HARNESSES PASSED`, exit code 0.
Requirements: POSIX sh, python3 (stdlib only), git, sha256sum,
tar. Network access is needed only for the shallow pinned clone in
step 2; with `POSTFIATD_OFFLINE=1` and no source, step 3 is skipped
with a loud warning and only digest + harness checks run (CI never
sets this).
