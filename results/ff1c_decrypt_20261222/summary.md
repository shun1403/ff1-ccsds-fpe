# C decryption, APID cycle-walking, and an independent cross-check with a non-empty tweak (2026-12-22)

Correctness only; nothing here was timed. Commands: `HOW.md`. Raw output: `roundtrip.log`, `capitalone.log`.

## 1. Decryption and cycle-walking round trips (`bench/ff1c/test/roundtrip.c`, x86, gcc -O2)

Bit-packed path, radix 2, n = 27, all 2^27 inputs; cycle-walking excludes APID 0 and 2047 (2046·2^16 admissible inputs).
Keys: the NIST sample key `2B7E…4F3C` and a second key `C3F0…5B41`; tweaks: empty and the board's fixed 8-byte tweak `0123456789ABCDEF`.

| Key, tweak | Decrypt(Encrypt(x)) = x | cycle-walking: outputs distinct and admissible, D_cw(E_cw(x)) = x | calls 1 / 2 / 3 / ≥4 | > k_max = 4 |
|---|---|---|---|---|
| NIST, empty | 2^27 / 2^27 | yes, 134,086,656 | 133,955,699 / 130,842 / 115 / 0 | 0 |
| NIST, 8 B | 2^27 / 2^27 | yes, 134,086,656 | 133,955,717 / 130,806 / 133 / 0 | 0 |
| second key, 8 B | 2^27 / 2^27 | yes, 134,086,656 | 133,955,712 / 130,816 / 128 / 0 | 0 |
| second key, empty | 2^27 / 2^27 | yes, 134,086,656 | 133,955,703 / 130,834 / 119 / 0 | 0 |

The NIST-key call counts are identical to those of the board's 2^27 runs with the same key and tweaks
(`results/cyclewalk_bound_intfix_20261218/summary.md`: SAMV71 Dbit hw tw0, D sw tw8, Dbit hw tw8), i.e. the same permutation.

Random round trips (100,000 inputs per point and tweak length, empty and 8-byte per-input tweaks):
D at all 56 sweep points it handles and D32 at all 22, 15.6 million round trips; bit-packed (n = 20–32) and Dbit64 (n = 20–64), 11.6 million;
Dbit64 with cycle-walking at n = 41 and 57, 399,544. Mismatches: 0.

## 2. Independent implementation: capitalone/fpe v1.2.1 (`bench/review_v3/fulldomain_go_tweak`, Go 1.27.5)

C bit-packed path versus capitalone/fpe over all 2^27 inputs (the earlier check, `results/review_v3/fulldomain_*.txt`, used the NIST key and an empty tweak):

| Key, tweak | Mismatches | capitalone output a permutation |
|---|---|---|
| NIST, 8 B `0123456789ABCDEF` | 0 / 2^27 | yes |
| second key, 8 B | 0 / 2^27 | yes |
| second key, empty | 0 / 2^27 | yes |

With these, radix-2 outputs under a non-empty tweak are checked against an independent implementation, not only against the authors' engines.
