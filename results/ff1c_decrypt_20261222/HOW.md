# How these results were produced (2026-12-22)

Correctness checks only; no timing was measured.

```sh
# C decryption and APID cycle-walking (bench/ff1c/ff1c_dec.h, ff1_dec.inc, ff1c_dec_sw.c) and their test
cd bench/ff1c && mkdir -p build/dec_20261222
gcc -O2 -std=c99 -Wall -Wextra -I. -pthread aes_sw.c ff1c_common.c ff1c_sw.c ff1c_dec_sw.c test/roundtrip.c \
    -o build/dec_20261222/roundtrip
K2=C3F0A1B27D4E95186B2F0E3D9A7C5B41          # second key (arbitrary, fixed)
./build/dec_20261222/roundtrip full27 2B7E151628AED2A6ABF7158809CF4F3C - 4
./build/dec_20261222/roundtrip full27 2B7E151628AED2A6ABF7158809CF4F3C 0123456789ABCDEF 4
./build/dec_20261222/roundtrip full27 $K2 0123456789ABCDEF 4
./build/dec_20261222/roundtrip full27 $K2 - 4
./build/dec_20261222/roundtrip sample host/sweep_grid.txt 100000          # -> roundtrip.log

# Tables of the C bit-packed path for the independent comparison (2^27 x uint32 LE, about 512 MB each, not released)
./build/dec_20261222/roundtrip table 2B7E151628AED2A6ABF7158809CF4F3C 0123456789ABCDEF t_nist_tw8.bin
./build/dec_20261222/roundtrip table $K2 0123456789ABCDEF t_k2_tw8.bin
./build/dec_20261222/roundtrip table $K2 - t_k2_tw0.bin

# capitalone/fpe v1.2.1 (Go 1.27.5); the module is fetched by the Go toolchain as pinned in go.sum
cd bench/review_v3/fulldomain_go_tweak && go build -o fdt .
./fdt t_nist_tw8.bin 2B7E151628AED2A6ABF7158809CF4F3C 0123456789ABCDEF
./fdt t_k2_tw8.bin $K2 0123456789ABCDEF
./fdt t_k2_tw0.bin $K2 -                                                   # -> capitalone.log
```

The 8-byte tweak `0123456789ABCDEF` is the fixed tweak of the board's 2^27 runs (`bench/samv71/fw_bench/main.c`, `do_sweep`),
so the cycle-walking call counts can be compared with those runs.
