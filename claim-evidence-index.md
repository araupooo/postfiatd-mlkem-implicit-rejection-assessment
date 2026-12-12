# Claim-to-Evidence Index

Pinned postfiatd commit `0085a1ff885d6a446369cf73a4430f75af22be55`.
Claims are numbered in `assessment-report.md`. "Regenerated" means
CI re-derives the evidence from pinned git objects and requires an
empty diff against the committed file.

| Claim | Statement (short) | Evidence |
|---|---|---|
| M1 | No ML-KEM/Kyber path in pinned tree | `mlkem-path-inventory.md` sections 1-3 (regenerated); `scripts/outputs/extract_inventory.log` pattern counts; `scripts/outputs/inventory.json` |
| M2 | Absence covers every integration point | `mlkem-path-inventory.md` section 3 verdict table; section 2 per-surface counts summing to 1,783 |
| M3 | Near-miss hits are non-KEM | `mlkem-path-inventory.md` section 4 resolved hits with permalinks |
| M4 | Key types are secp256k1/ed25519 only | [KeyType.h:28](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/protocol/KeyType.h#L28); inventory section 5 |
| M5 | Node identity secp256k1; handshake signs TLS-Finished shared value | [NodeIdentity.cpp:54](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/main/NodeIdentity.cpp#L54); [Handshake.cpp:148](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/overlay/detail/Handshake.cpp#L148) |
| M6 | OpenSSL 1.1.1w TLS, no configured groups | [conanfile.py:30](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/conanfile.py#L30); [make_SSLContext.cpp:104](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/libxrpl/basics/make_SSLContext.cpp#L104); zero group-config hits in inventory search |
| M7 | gRPC insecure; TMPublicKey classical; vendored classical only | [GRPCServer.cpp:572](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/src/xrpld/app/main/GRPCServer.cpp#L572); [ripple.proto:80](https://github.com/postfiatorg/postfiatd/blob/0085a1ff885d6a446369cf73a4430f75af22be55/include/xrpl/proto/ripple.proto#L80); inventory section 5 |
| M8 | No PQ amendment registered (107 names) | `mlkem-path-inventory.md` sections 3/5 (regenerated count); features.macro permalink there |
| M9 | 240 ACVP KAT cases pass | `scripts/outputs/mlkem_harness.log` kat lines; `scripts/kat_vectors/` file SHA-256 lines in log |
| M10 | Implicit rejection = J(z\|\|c), no explicit rejection signal | harness log `implicit rejection` lines per parameter set/position |
| M11 | Tamper determinism; distinct Kbar | harness log `tampered determinism` and `distinct corruptions` lines |
| M12 | Malformed lengths + 7.2/7.3 checks rejected | harness log `malformed` / `modulus check` / `hash check` lines |
| M13 | Seeded determinism; FIPS 203 sizes | harness log `keygen determinism` / `encaps determinism` lines |
