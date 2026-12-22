# A Fixed-Width Implementation of NIST FF1 for Low Earth Orbit Satellite Packet Identifiers on Embedded Processors — code and data

This repository holds the implementation, test harnesses, board firmware, raw measurement logs and analysis scripts
behind the timing and correctness results of the manuscript

> Seung-Hun Baek and Su-Hyun Kim, "A Fixed-Width Implementation of NIST FF1 for Low Earth Orbit Satellite Packet Identifiers on Embedded Processors," revised manuscript submitted to *IEEE Access*.

What it covers:

- **FF1 in portable C99** (`bench/ff1c/`): the NIST SP 800-38G FF1 baseline on GMP (configuration A), the
  P-block-precomputed variant (C), our reimplementation of Yang et al. (2024) on GMP (Y), and the fixed-width paths
  of the paper — uint64 (D), uint32 (D32) and radix-2 bit-packed (Dbit, and Dbit64 for 20 ≤ n ≤ 64) — plus B (uint64
  without precomputation), AES-128/256, AES-CTR, AES-GCM and AES-CMAC baselines. No heap on the packet path, no exceptions, no `__int128`.
  Every FF1 configuration computes the NIST FF1 function.
- **Correctness**: cross-checks against the authors' own C++ reference engines (`src/applications/model/`,
  `bench/review_*`), the NIST/FIPS/RFC test vectors, OpenSSL (CMAC), and the third-party Go library
  capitalone/fpe v1.2.1 over the full 2^27 domain (empty tweak; for the C bit-packed path also a fixed 8-byte tweak
  and a second key). C decryption round trips: the bit-packed path over all 2^27 inputs (with inverse cycle-walking
  over the admissible ones) and the other fixed-width paths on random inputs.
- **Timing on three platforms**: x86 (WSL2), Raspberry Pi 3B (Cortex-A53) and a SAM V71 Xplained Ultra board
  (ATSAMV71Q21B, Cortex-M7 at 300 MHz, bare metal, DWT cycle counter), with the raw logs of every campaign, including
  the radix·n sweep on all three platforms (66 domains; on the board with the AES peripheral and with software AES).
- **Analyses** used in the paper: CPU utilization per core, per-packet energy, cycle-walking bound and WCET,
  table-lookup alternative, traffic-analysis attacks, the optional counter-hiding extension (the identifier block plus
  Packet Sequence Count and Message Type Counter, 57 or 41 bits, with an epoch tweak) with its pre-registered
  packet-length test, the path-selection guide, and the two figures drawn from the data.

Source comments and READMEs inside sub-folders are written in **Korean**; this file and the
commands below are enough to build and run everything.

**Which results the manuscript uses.** In December 2026 the fixed-width paths B, D and D32 were changed to keep the two
Feistel halves as integers between rounds, as in the algorithm of the manuscript (Table 3); the earlier code converted
between digit arrays and integers in every round. The outputs did not change. All timing numbers of the revised
manuscript come from the campaigns run with the new code: `results/ff1c_x86_intfix2_20261210` (x86),
`results/ff1c_pi_intfix2_20261212` (Pi), `results_samv71/fw_bench/intfix_20261210` (board), `results_samv71/energy_20261212`,
`results_samv71/code_size_intfix_20261210`, the board sweep `results_samv71/fw_bench/grid_20261215`, and the Yk runs of
Section V-D (`results_samv71/fw_bench/yk_20261218`, `results/ff1c_x86_yk_20261218`). The derived numbers are computed
in `results/ms_numbers_intfix_20261213/derive.py` (output `numbers.md`), those of the sweep and the Yk comparison in
`grid_20261215/derive_grid.py` (`grid.md`) and `yk_20261218/derive_yk.py` (`yk.md`). The earlier campaigns
(dated 2026-11-10 to 2026-12-06) are kept: the unchanged configurations, the comparison scripts and the build-to-build
variation reported in the limitations read them.

## Layout

| Path | Contents |
|---|---|
| `bench/ff1c/` | C99 library (`ff1_fast.inc`: B/D/D32/Dbit/Dbit64, `ff1_mp.inc`: A/C/Y on GMP, `aead.inc`: CTR/GCM/CMAC, `aes_sw.c`; `ff1c_dec.h`/`ff1_dec.inc`/`ff1c_dec_sw.c`: decryption of D/D32/Dbit/Dbit64 and APID cycle-walking with its inverse, added 2026-12-22 as a separate module so the measured encryption code is unchanged), `test/xcheck.cc` (cross-check), `test/roundtrip.c` (decryption and cycle-walking round trips, capitalone comparison tables), `test/dbit64_pycmp.py`, `host/` (x86/Pi timing harness, campaign and aggregation scripts, radix·n grid) |
| `bench/samv71/fw_bench/` | Board measurement firmware (serial commands `RUN`, `QUICK`, `EXT`, `QUICKX`, `WIDE`, `QUICKW`, `GRID`, `QUICKG`, `SWEEP`, `LOOP`), AES-peripheral backend (`ff1c_hw*.c`, `aes_hw.c`), generated test vectors |
| `bench/samv71/common/`, `size_probe/`, `tools/` | Board support code; per-configuration code-size probe; Pi-side runner, campaign chains, serial-log and energy aggregation |
| `bench/samv71/vendor/` | Microchip SAMV71 DFP 4.13.257 subset and Arm CMSIS 5.9.0 Core headers (Apache-2.0, unmodified) |
| `src/applications/model/ff1-engine-*.h`, `bench/review_v1..v3`, `bench/fair_v2` | C++ reference engines used by the cross-checks (header-only) |
| `bench/review_v3/` | `fulldomain.cc` + `fulldomain_go/` (2^27 comparison with capitalone/fpe, empty tweak) and `fulldomain_go_tweak/` (the same with an 8-byte tweak and a second key, 2026-12-22), `cw_keys.cc` (cycle-walking over 12 keys), `ff1_tool.cc`, `cluster_attack_v2.py`, `label_attack.py` (traffic-analysis attacks), `label_attack_ctr.py`, `label_attack_ctr_len.py`, `ctrhide_tool.c` (counter-hiding extension), `ff1_ref.py` (independent Python FF1) |
| `results/` | Host results used by the manuscript: `ff1c_x86_intfix2_20261210` (x86) and `ff1c_pi_intfix2_20261212` (Pi), each with `main/` (30-run campaign), `sweep/` (radix·n sweep; on x86 also the AES-256 factorial) and `dbit64/` (Dbit64, radix 2, n = 20–64); the x86 folder also holds `xcheck/` (correctness logs of this code). `ms_numbers_intfix_20261213` (every derived number of the manuscript), `path_guide_intfix_20261213` (path-selection guide), `cyclewalk_bound_intfix_20261218` and `table_lookup_intfix_20261218` (cycle-walking bound and table-lookup sizes from the current inputs; scripts in `cyclewalk_bound/` and `table_lookup/`, see each folder's `HOW.md`), `ff1c_x86_yk_20261218` (Yang re-implementation with the chunk constants precomputed, Sec. V-D), `label_attack`, `label_attack_ctr`, `label_attack_ctr_len`, `review_v3/*`. Earlier code: `ff1c_x86`, `ff1c_pi`, `ff1c_x86_sweep`, `ff1c_pi_sweep`, `ff1c_x86_dbit64`, `ff1c_pi_dbit64`, `cpu_util_120B`, `path_guide`, `cyclewalk_bound`, `table_lookup` (162 B packet rate and the 2026-11-10 board campaign); `ff1c_x86_intfix_20261209`, `ff1c_pi_intfix_20261209` (first run of the new code, superseded by two output-preserving speed fixes) |
| `results_samv71/` | Board results used by the manuscript: `fw_bench/intfix_20261210` (`run_O2`, `run_Os`: AES-128, 30 runs; `wide_O2`: counter-hiding blocks; `ext_O2`: AES-256, peripheral GCM, CMAC; `abold_O2`: same-day runs of the previous image), `fw_bench/intfix_sweep_*_O2.serial` (2^27 exhaustive runs of D and D32), `fw_bench/grid_20261215` (radix·n sweep, 5 runs; `grid.md` from `derive_grid.py`; `xcheck/`), `code_size_intfix_20261210`, `energy_20261212`, `fw_bench/yk_20261218` (Y vs Yk vs D in one build, Sec. V-D; `derive_yk.py` → `yk.md`), `fw_bench/review_20261217` (reruns of the manuscript firmware, all within 1.05 %), raw serial logs. Earlier code: `fw_bench/campaign_20261110`, `fw_bench/ext_20261120`, `fw_bench/sweeps_20261111.md`, `fw_bench/cmac_20261205`, `fw_bench/wide_20261206`, `code_size_v2`, `code_size_cmac_20261205`, `code_size_dbit64_20261206`, `energy_20261202` |
| `figures/make_figures.py` | Draws the board figure and the radix·n sweep figure from the CSV files (no re-measurement); `python3 figures/make_figures.py intfix` draws the manuscript's Figures 2 and 3 |
| `ns3/` | Optional: the NS-3.35 application and scenario used only for the format check of Section V-B1 (see `ns3/README.md`) |

Each result folder contains its raw data (`raw_runs.csv` or serial logs), the aggregate (`summary.csv`,
`summary.md`) and, where relevant, the environment record (`host_env.txt`) or the script that produced it.

## Manuscript → files

Table and figure numbers follow the revised manuscript (December 2026: Tables 1–12, Figures 1–3); section titles are given
in case numbering changes. Every derived number (ratios, CPU utilization, WCET, CMAC, energy, factorial shares, AES-256)
is computed in `results/ms_numbers_intfix_20261213/derive.py` → `numbers.md`.

| Manuscript | Files |
|---|---|
| Sec. III-B1 counter-hiding extension (57/41-bit block, epoch tweak) | `bench/ff1c/ff1_fast.inc` (`ff1_Dbit64_*`), `results/label_attack_ctr/` (input repeats with and without the epoch tweak) |
| Sec. III-B2 integrity: AES-CMAC cost on the board | `results_samv71/fw_bench/intfix_20261210/ext_O2/` (`cmac120`), `numbers.md`; earlier CMAC campaign: `results_samv71/fw_bench/cmac_20261205/` |
| Sec. IV-C fixed-width paths, Table 3 (algorithm) | `bench/ff1c/ff1_fast.inc` (`ff1_D_*`, `ff1_D32_*`, `ff1_Dbit_*`, `ff1_Dbit64_*`) |
| Sec. IV-E bound of the uint64 path (earlier C++ code with the bound max(M_u, M_v) < 2^64: 228 of 2,000 random inputs wrong at radix 10, n = 38) | `results/review_v2/fastpath_before_fix.csv` (row `10,38`), `results/review_v2/fastpath_after_fix_o2.csv` |
| Sec. IV-E key usage, tweak, table-lookup alternative | `results/table_lookup_intfix_20261218/` (sizes and build time), `numbers.md` (time) |
| Sec. V-A3 environment, Table 4 | `host_env.txt` in `results/ff1c_x86_intfix2_20261210/` and `results/ff1c_pi_intfix2_20261212/`, `ENV` lines of `results_samv71/fw_bench/*.serial` |
| Sec. V-B1 format and correctness | `bench/ff1c/test/xcheck.cc`; `results/ff1c_x86_intfix2_20261210/xcheck/` (FIPS/SP 800-38G/RFC vectors, random 100,000, radix·n grid, Dbit64, 2^27 exhaustive for D/D32/Dbit); `results/review_v3/fulldomain_*.txt` (capitalone/fpe, empty tweak); `results/ff1c_decrypt_20261222/` (C decryption and cycle-walking round trips over 2^27, and capitalone/fpe with an 8-byte tweak and a second key); board 2^27 exhaustive runs of D and D32: `results_samv71/fw_bench/intfix_sweep_*_O2.serial` (earlier code: `sweeps_20261111.md`); Dbit64: `results/ff1c_x86_dbit64/` (`fulldbit64.log`, `pycmp.log`, `kat.log`); board sweep outputs: `results_samv71/fw_bench/grid_20261215/` (`xcheck/`, `chk=ok` on every `RES` line of `grid_O2.serial`); 2^27 exhaustive check of the GMP configurations A, C and Yang (empty tweak) and rerun of all checks on the current code: `results/ff1c_x86_intfix2_20261210/xcheck_20261217/` (`fullmp.log`, `full.log`, `run_all.sh`); NS-3 format check (NIST FF1 reference engine): `results/review_v2/pus13/logs/single_nist_hdr13.log` |
| Sec. V-B1 cycle-walking bound, k_max, WCET | `results/cyclewalk_bound_intfix_20261218/`, `results/review_v3/cyclewalk_keys/`, `numbers.md` (WCET) |
| Sec. V-B3 attacks on plaintext header fields, Table 5 | `results/review_v3/cluster_attack_v2/` (`bench/review_v3/cluster_attack_v2.py`); per-class ARI of the event and verification flows: `results/review_v3/supp/attack_check/` (`bench/supp/attack_check/attack_check.py`) |
| Sec. V-B3 labeling attack | `results/label_attack/` (`bench/review_v3/label_attack.py`) |
| Sec. V-B3 counter-hiding extension, Table 6 | `results/label_attack_ctr/` (`label_attack_ctr.py`), `results/label_attack_ctr_len/` (`label_attack_ctr_len.py`; the plan `PLAN.md` fixed the decision criteria before the run; its summary gives the hashes) |
| Sec. V-C Table 7 (per-packet time, three platforms) | `results/ff1c_x86_intfix2_20261210/main/`, `results/ff1c_pi_intfix2_20261212/main/`, `results_samv71/fw_bench/intfix_20261210/run_O2/`; peripheral GCM: `.../intfix_20261210/ext_O2/` |
| Sec. V-C Table 8 (board cycles, distribution, code, RAM, stack) | `results_samv71/fw_bench/intfix_20261210/run_O2/` (cold maxima, `stack=`), `results_samv71/code_size_intfix_20261210/code_size.csv` |
| Sec. V-C Table 9 (max packet rate, CPU utilization, energy) | `numbers.md`, `results_samv71/energy_20261212/` |
| Sec. V-C cost of the counter-hiding extension | `results_samv71/fw_bench/intfix_20261210/wide_O2/`, `results/ff1c_x86_intfix2_20261210/dbit64/`, `results/ff1c_pi_intfix2_20261212/dbit64/` |
| Sec. V-C Figure 2 (board: code size and time) | `figures/make_figures.py intfix` (`fig_board`) |
| Sec. V-D Table 10 (factorial: precomputation × integer representation), AES-256 | `main/` of the x86 and Pi folders, `results_samv71/fw_bench/intfix_20261210/run_O2/`; AES-256: `results/ff1c_x86_intfix2_20261210/sweep/` (`aes256` rows), `results_samv71/fw_bench/intfix_20261210/ext_O2/` |
| Sec. V-D Yang et al. comparison, radix·n sweep, Figure 3, Table 11 | `results/ff1c_x86_intfix2_20261210/sweep/`, `results/ff1c_pi_intfix2_20261212/sweep/`, `results_samv71/fw_bench/grid_20261215/` (`grid.md`, `grid_points.csv` from `derive_grid.py`), `figures/make_figures.py intfix` (`fig_sweep`), `results_samv71/code_size_intfix_20261210/code_size.csv`; chunk-constant variant Yk: `results_samv71/fw_bench/yk_20261218/yk.md`, `results/ff1c_x86_yk_20261218/` |
| Sec. V-D Table 12 (path-selection guide) | x86 and Pi columns: `results/path_guide_intfix_20261213/` (`compute_path_guide.py`); board column: `results_samv71/fw_bench/grid_20261215/grid.md` |
| Sec. V-D limitations: build-to-build variation of the GMP configurations on the board | `numbers.md` (last section; reads `campaign_20261110`, `ext_20261120`, `cmac_20261205`, `intfix_20261210/abold_O2`) |

## Requirements

- Linux with gcc/g++ (x86 results used gcc 11.4.0, Ubuntu 22.04 under WSL2), Python 3 (standard library; the figure
  script also needs matplotlib), OpenSSL development headers (`libssl-dev`, for `xcheck`'s CMAC checks; CTR and GCM are checked against the C++ engines and the GCM test cases).
- **GMP 6.3.0**, not included. Build it from the official tarball
  (`gmp-6.3.0.tar.xz`, sha256 `a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898`):
  - x86: `./configure --disable-shared --enable-static --prefix=$HOME/opt/gmp-6.3.0-x86_64 && make && make check && make install`
  - Cortex-M7 (one build per optimization level, `O` = `O2` or `Os`):
    `./configure --host=arm-none-eabi --disable-assembly --disable-shared --enable-static --prefix=$HOME/opt/gmp-6.3.0-cm7-$O CC="arm-none-eabi-gcc --specs=nosys.specs" CFLAGS="-mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard -$O -ffunction-sections -fdata-sections"`.
    GMP 6.3.0 has no Cortex-M assembly, hence `--disable-assembly`.
  - Raspberry Pi 3B: Debian package `libgmp-dev 2:6.3.0+dfsg-3`.
- Board: **Arm GNU Toolchain 14.2.Rel1** (`arm-none-eabi`, expected at `~/opt/arm-gnu-toolchain-14.2.rel1-x86_64-arm-none-eabi/bin`, or set `TC=`),
  **OpenOCD** 0.12 (CMSIS-DAP, on-board EDBG), a serial terminal at 115200 8N1.
- Optional: Go (for `fulldomain_go`, fetches `github.com/capitalone/fpe v1.2.1`), NS-3.35 (for `ns3/`).

## Reproducing

### 1. Correctness (x86)

```bash
cd bench/ff1c && mkdir -p build/x86 && cd build/x86 && GMP=$HOME/opt/gmp-6.3.0-x86_64
for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common; do
  gcc -O2 -std=c99 -Wall -Wextra -Wpedantic -I $GMP/include -c ../../$f.c -o $f.o; done
g++ -O2 -std=c++17 -Wall -I $GMP/include -I ../../../../src/applications/model -I ../../../review_v3 \
  -I ../../../review_v2 -I ../../../review_v1 -I ../../../fair_v2 ../../test/xcheck.cc *.o $GMP/lib/libgmp.a \
  -o xcheck -lcrypto -lpthread
./xcheck kat && ./xcheck kat256          # FIPS-197, SP 800-38G samples, GCM test cases, RFC 4493 / SP 800-38B CMAC, OpenSSL
./xcheck random 100000                   # radix 2, n = 27, empty and 8-byte tweaks, all 7 configurations; GMP allocations = 0
./xcheck random256 100000
./xcheck grid 2000 ../../host/sweep_grid.txt    # radix·n grid: every configuration vs the reference, or correct refusal
./xcheck full 12 && ./xcheck fullmp 12   # 2^27 exhaustive (12 threads): D/D32/Dbit and A/C/Y vs the C++ fixed-width engine
./xcheck vectors > /tmp/v.h && diff /tmp/v.h ../../../samv71/fw_bench/ff1c_vectors.h   # regenerates the board's vector header
./xcheck dbit64 10000                    # Dbit64: radix 2, every n in 20..64, tweaks 0/4/8, two keys, vs the C++ NIST engine, A and D (and Dbit for n ≤ 32)
./xcheck fulldbit64 12                   # 2^27 exhaustive at n = 27: Dbit64 == Dbit
./xcheck dbit64dump 30 | python3 ../../test/dbit64_pycmp.py   # independent Python FF1 (needs the `cryptography` package)
./xcheck vectorswide > /tmp/w.h && diff /tmp/w.h ../../../samv71/fw_bench/ff1c_vectors_wide.h   # digests for the board's WIDE command
./xcheck vectorsgrid ../../host/sweep_grid.txt > /tmp/g.h && diff /tmp/g.h ../../../samv71/fw_bench/ff1c_vectors_grid.h   # points and digests for GRID
```

The logs of these checks for the code in this repository are in `results/ff1c_x86_intfix2_20261210/xcheck/` (`run_checks.sh`
ran them in `bench/ff1c/build/x86`, next to `xcheck`; copy it there to rerun them, since it writes its logs into its own
folder) and `results_samv71/fw_bench/grid_20261215/xcheck/`.

Independent implementation over the full domain (C++ engine vs capitalone/fpe):

```bash
cd bench/review_v3 && mkdir -p bin && I="-I ../../src/applications/model -I ../fair_v2 -I ../review_v1 -I ../review_v2"
g++ -O2 -std=c++17 -pthread $I fulldomain.cc -o bin/fulldomain && bin/fulldomain /tmp/ours.bin 8   # 512 MiB table
(cd fulldomain_go && go build -o ../bin/fulldomain_go .) && bin/fulldomain_go /tmp/ours.bin
```

The same comparison with an 8-byte tweak and a second key (C bit-packed path against capitalone/fpe), and the C
decryption and cycle-walking round trips: commands in `results/ff1c_decrypt_20261222/HOW.md`.

### 2. Host timing (x86, Raspberry Pi 3B)

Run timing alone on an otherwise idle machine; the scripts pin to one CPU (`CPU=`) and refuse to overwrite an existing `raw_runs.csv`.

```bash
cd bench/ff1c && GMP=$HOME/opt/gmp-6.3.0-x86_64
for O in O2 Os; do for D in x86-$O x86v2-$O; do mkdir -p build/$D   # x86-*: 30-run campaign, x86v2-*: sweep (same binary)
  for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common host/host_bench; do
    gcc -$O -std=c99 -Wall -Wextra -Wpedantic -I . -I $GMP/include -c $f.c -o build/$D/$(basename $f).o; done
  gcc build/$D/*.o $GMP/lib/libgmp.a -lm -o build/$D/host_bench; done; done
build/x86-O2/host_bench Dbit 8 100000 0            # one line of key=value statistics: mode, tweak, N, rep [radix n keybits]
# 30-run campaign (A B C D D32 Dbit Y × tweak 0/8, CTR, GCM; -O2 and -Os), then aggregate:
OUT=/tmp/x86_campaign CPU=3 host/run_host_campaign.sh && python3 host/aggregate_host.py /tmp/x86_campaign
# radix·n sweep and AES-256 factorial:
OUT=/tmp/x86_sweep CPU=3 host/run_sweep_campaign.sh && python3 host/aggregate_sweep.py /tmp/x86_sweep
# Dbit64 (radix 2, n = 20..64, all configurations, tweak 8; Dbit64 also with a 4-byte tweak):
OUT=/tmp/x86_dbit64 BIN=build/x86v2-O2/host_bench PLAT=x86 CPU=3 host/run_dbit64_campaign.sh   # aggregate: see results/ff1c_x86_dbit64/aggregate.py
```

On the Raspberry Pi 3B, copy `bench/ff1c/` to `~/ff1c_bench/` and run `host/pi_campaign.sh`, `host/pi_sweep_campaign.sh` or `host/pi_dbit64_campaign.sh`
(they build with the Debian GMP, set the `performance` governor, pin to CPU 3 and record `vcgencmd` state).
The campaigns used by the manuscript ran all three in one go: `results/ff1c_x86_intfix2_20261210/run_all.sh` on x86 and
`host/pi_intfix2_campaign.sh` on the Pi; both first compare the new harness with the previous one on the unchanged configurations.
Unplug other USB devices and reboot first; wait until boot-time services are idle.

### 3. Board (SAM V71 Xplained Ultra)

```bash
bench/samv71/fw_bench/build.sh             # -O2 → bench/samv71/fw_bench/build/fw_bench_O2.elf; prints src_hash
OPT=-Os bench/samv71/fw_bench/build.sh
openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg \
        -c "program bench/samv71/fw_bench/build/fw_bench_O2.elf verify reset exit"
```

The firmware prints `ENV` lines (chip ID, clocks, `src_hash`, measured CPU cycles per second), `OVH` and `READY` on the
EDBG virtual COM port (115200 8N1), then accepts one command per line:

- `RUN r` — correctness gate (AES/FF1 test vectors, radix-2 vectors, CTR/GCM/CMAC against x86 digests) followed by the
  50-configuration AES-128 table in an order shuffled by `r`; one `RES` line per configuration, then `END`.
- `EXT r` — the extended table (AES-256, AES-peripheral GCM mode, CMAC); `QUICK r` / `QUICKX r` are 1/50-size smoke tests.
- `WIDE r` — the 30-configuration table for the counter-hiding blocks: Dbit64 at n = 27/41/57 (tweak 4 and 8, warm and
  cold) and D/D32/Y/A at n = 41/57, each output digest compared with `ff1c_vectors_wide.h`; `QUICKW r` is its smoke test.
- `GRID r` — the radix·n sweep: the 66 domains of `bench/ff1c/host/sweep_grid.txt` plus radix 2, n = 41/57, 8-byte
  tweak, cache warm, AES peripheral and software AES, configurations Y, D, D32, Dbit, Dbit64 where they apply and C where
  the modulus exceeds 2^56. The inputs are those of the x86 harness; the gate checks every point's session set-up and
  first 16 outputs, and every `RES` line compares its output digest with `ff1c_vectors_grid.h` (`chk=ok`). `QUICKG r` runs
  it with 1/50 of the packets.
- `SWEEP <D|D32|Dbit> <sw|hw> <0|8>` — all 2^27 inputs, digest compared with the x86 value.
- `LOOP <cfg> <aes> <secs>` — runs one configuration back-to-back for the current/energy measurement.

Aggregate a captured serial log with `python3 bench/samv71/tools/aggregate_fw_bench.py <outdir> <log.serial>`.
We host the board on a Raspberry Pi and drive it from a PC: set `PI_HOST=user@host` and use
`bench/samv71/tools/pi_bench.sh {flash|one|campaign|fetch}` (copies `pi_runner.sh` to the Pi), or `chain*.sh` on the Pi
for unattended 30-run campaigns (`chain_intfix.sh` for the 2026-12-10 campaigns, `chain_wide.sh` for `WIDE`, `chain_grid.sh` for `GRID`). Energy: `tools/energy_run.py` (on the Pi, Keysight 34460A over USBTMC in series with the
MCU current header) and `tools/aggregate_energy.py`. Code size: `bench/samv71/size_probe/build_probe.sh`.

**Board safety.** The I2C bus (TWIHS0) also carries an AT24MAC402 EEPROM whose address 0x37 sets an irreversible write
protection. `common/oled.c` only writes to the OLED addresses 0x3C/0x3D; keep such a whitelist in any code that writes to this bus.

### 4. Analyses and figures

Each script reads the result files above and rewrites its own `summary.md`/CSV (no measurement); run them on a copy to
compare. Rerun on this repository, the commands in the first block below reproduce every output file byte for byte and
the figures pixel for pixel, except `results_samv71/energy_20261212/summary.md`, whose comparison with the earlier energy run and the
voltage note were added by hand (its `summary.csv` and `per_rep.csv` are reproduced). The results used by the revised manuscript:

```bash
for s in run_O2:intfix_O2 run_Os:intfix_Os wide_O2:intfix_wide_O2 ext_O2:intfix_ext_O2 abold_O2:abold_O2; do
  python3 bench/samv71/tools/aggregate_fw_bench.py results_samv71/fw_bench/intfix_20261210/${s%%:*} results_samv71/fw_bench/${s##*:}.serial; done
python3 bench/samv71/tools/aggregate_fw_bench.py results_samv71/fw_bench/grid_20261215 results_samv71/fw_bench/grid_O2.serial
python3 results_samv71/fw_bench/grid_20261215/derive_grid.py          # → grid.md, grid_points.csv
OUT=results/cyclewalk_bound_intfix_20261218 PKT_BYTES=120 BOARD_SUMMARY=results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv   python3 results/cyclewalk_bound/compute_cyclewalk_bound.py
OUT=results/table_lookup_intfix_20261218 X86_SUMMARY=results/ff1c_x86_intfix2_20261210/main/summary.csv   PI_SUMMARY=results/ff1c_pi_intfix2_20261212/main/summary.csv BOARD_SUMMARY=results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv   python3 results/table_lookup/compute_table_lookup.py
python3 bench/samv71/tools/aggregate_fw_bench.py results_samv71/fw_bench/yk_20261218 results_samv71/fw_bench/yk_O2.serial
python3 results_samv71/fw_bench/yk_20261218/derive_yk.py              # → yk.md (Yang chunk constants, board + x86)
python3 results_samv71/fw_bench/review_20261217/compare.py            # reruns vs the original campaigns
python3 bench/samv71/tools/aggregate_energy.py results_samv71/energy_20261212 results_samv71/energy_20261212/raw/energy_20261212 --volts 3.3023 --volts-measured \
  --tpkt intfix_20261210/run_O2/summary.csv,intfix_20261210/ext_O2/summary.csv --same-build bf634551153db8ad
python3 results/ms_numbers_intfix_20261213/derive.py                  # → numbers.md (every derived number)
python3 results/path_guide_intfix_20261213/compute_path_guide.py
python3 results_samv71/fw_bench/intfix_20261210/compare.py && python3 results/ff1c_x86_intfix2_20261210/compare_old.py \
  && python3 results/ff1c_pi_intfix2_20261212/compare_old.py && python3 results_samv71/code_size_intfix_20261210/compare_old.py   # new code vs earlier code
FIG_FONT_EN=/path/to/times.ttf FIG_FONT_KO=/path/to/korean.ttf python3 figures/make_figures.py intfix   # → figures/out_intfix/ (Figures 2 and 3)
```

Analyses that do not depend on the code change, and the scripts for the earlier campaigns. Here four `summary.md` files
differ from the rerun output: `results/cyclewalk_bound/` was written by an earlier version of its script (earlier
configuration names, same values), and `results_samv71/energy_20261202/`, `results/label_attack_ctr/` and
`results/label_attack_ctr_len/` contain text added by hand after the runs (the last two scripts also write the run time
and the plan hash; `label_attack_ctr.py` appends its result section to the existing file):

```bash
python3 results/cpu_util_120B/compute_cpu_util.py
python3 results/cyclewalk_bound/compute_cyclewalk_bound.py
python3 results/table_lookup/compute_table_lookup.py
python3 results/ff1c_pi_sweep/compare_x86.py
python3 bench/samv71/tools/aggregate_energy.py results_samv71/energy_20261202 results_samv71/energy_20261202/raw/energy_20261202 --volts 3.3077 --volts-measured
python3 bench/samv71/tools/aggregate_fw_bench.py results_samv71/fw_bench/cmac_20261205 results_samv71/fw_bench/cmac_O2.serial
python3 results_samv71/fw_bench/cmac_20261205/derive_cmac.py
python3 bench/samv71/tools/aggregate_fw_bench.py results_samv71/fw_bench/wide_20261206 results_samv71/fw_bench/wide_O2.serial
python3 results_samv71/fw_bench/wide_20261206/derive_wide.py
python3 results/ff1c_x86_dbit64/aggregate.py && python3 results/ff1c_pi_dbit64/aggregate.py
python3 results/path_guide/compute_path_guide.py && python3 results/path_guide/compute_path_guide_dbit64.py
cd bench/review_v3 && mkdir -p bin && g++ -O2 -std=c++17 -I ../../src/applications/model -I ../fair_v2 -I ../review_v1 -I ../review_v2 ff1_tool.cc -o bin/ff1_tool \
  && python3 cluster_attack_v2.py && python3 label_attack.py
# counter-hiding extension (these two rewrite their files in results/label_attack_ctr*/ — run on a copy to compare):
mkdir -p ../ff1c/build/ctrhide-x86 && GMP=$HOME/opt/gmp-6.3.0-x86_64 && gcc -O2 -std=c99 -I ../ff1c -I $GMP/include ctrhide_tool.c ../ff1c/aes_sw.c ../ff1c/ff1c_sw.c \
  ../ff1c/ff1c_common.c ../ff1c/ff1c_mp_sw.c ../ff1c/ff1c_mp_common.c $GMP/lib/libgmp.a -o ../ff1c/build/ctrhide-x86/ctrhide_tool \
  && python3 label_attack_ctr.py && python3 label_attack_ctr_len.py
FIG_FONT_EN=/path/to/times.ttf FIG_FONT_KO=/path/to/korean.ttf python3 figures/make_figures.py   # earlier campaigns → figures/out/
```

## Provenance: which build produced which result

Every board run prints `src_hash` (sha256 over all firmware sources, first 16 hex digits) in its `ENV` lines; runs with
different hashes are never mixed in one table. The ELF images themselves are not included (they embed local paths);
their sha256 are listed for reference.

| Result | Build | src_hash | ELF sha256 |
|---|---|---|---|
| `results_samv71/fw_bench/campaign_20261110` (-O2), 2^27 sweeps | 2026-11-10 | `608a819275dc7de0` | `a21c7564f671a99cf33d4683d01173228f5b18469f5ef1345300673fc1805bad` |
| `results_samv71/fw_bench/campaign_20261110` (-Os) | 2026-11-10 | `608a819275dc7de0` | `a5b1c3926e027a68dc9bc7d774ed34fb1e6ba2cb579ff2ed2be445aa185c7313` |
| `results_samv71/fw_bench/ext_20261120` (-O2) | 2026-11-20 | `da8abf57c1263b77` | `6c7498cd8a4baf82d51f40def32783418c1947035a68aeff71f6fb6ba487d7f5` |
| `results_samv71/fw_bench/ext_20261120` (-Os) | 2026-11-20 | `da8abf57c1263b77` | `67130bc6da503637e0369e79e28151637bd4698931c6280ec0d8c90490b05534` |
| `results_samv71/energy_20261202` (MCU current under the `LOOP` command) | 2026-12-02 | `7f4e08f6930aa3f2` | `fadb5b76602c61e14dace572770a1e47c405163fd393140dd5a539d82b7154f7` |
| `results_samv71/fw_bench/cmac_20261205` (AES-CMAC) | 2026-12-05 | `9bfc80f43c730e3a` | `93e5a6e05c9421b74cfc3fbe0eac0d53db95da4bddd283271c87997c8c3b16e8` |
| `results_samv71/fw_bench/wide_20261206` (Dbit64, `WIDE`); `results_samv71/fw_bench/intfix_20261210/abold_O2` (same image, rerun 2026-12-10) | 2026-12-06 | `9f6c0afdb4191c81` | `28a397523667f59224062f7fd99bacab368ab32fdd357121d8b0b051143eae2a` |
| `results_samv71/fw_bench/intfix_20261210` (`run_O2`, `wide_O2`, `ext_O2`), `fw_bench/intfix_sweep_*_O2.serial`, `results_samv71/energy_20261212` | 2026-12-10 | `bf634551153db8ad` | `8fd37c0e6f6189c91ba1b95a892cd8e46c6da0dc73d4651310255022410d1ffd` |
| `results_samv71/fw_bench/intfix_20261210` (`run_Os`) | 2026-12-10 | `bf634551153db8ad` | `5748e840a0ff5c6083f9aa91037e1fd3ccbf01b008cb8e5c58c455b2b322e380` |
| `results_samv71/fw_bench/grid_20261215` (`GRID`), `results_samv71/fw_bench/review_20261217` (reruns, with the 2026-12-10 and 2026-12-15 images) | 2026-12-15 | `9d1599a165ca457c` | `bc3d1d15df29e8258efd4d4e0e99fff0312a54fed8f7e6b52cf882679926d72f` |
| `results_samv71/fw_bench/yk_20261218` (`YK`, built with `XDEF=-DFF1C_YK TAG=_yk`); also the firmware sources in this repository (see below) | 2026-12-18 | `a3bf6b9a9ca2732f` | `b13775190524398c25a81c6a2179e189f075802174e039826f9f54893b16315b` |

Host binaries: the sha256 of every timed executable is in `results/*/host_env.txt` or `results/*/binaries.sha256`.

**Source version.** The sources here are the latest version. The firmware sources are those of 2026-12-18 (`src_hash`
a3bf6b9a9ca2732f). The C decryption added on 2026-12-22 (`bench/ff1c/ff1c_dec.h`, `ff1_dec.inc`, `ff1c_dec_sw.c`) is not
built into the firmware, but `bench/samv71/fw_bench/build.sh` hashes every `.h` and `.inc` file in `bench/ff1c/`, so on
the files in this repository it prints `src_hash` 1dba776dba872440, and a3bf6b9a9ca2732f without those two files. The
2026-12-18 change only adds the analysis variant Yk (Yang et al. with the chunk constants computed once per session)
under `#ifdef FF1C_YK`. Without that flag the x86 objects are byte-identical to the 2026-12-15 code, and the firmware's
flash image equals `grid_O2.elf` once the embedded date and `src_hash` strings are fixed with `BUILD_DATE_FIX` and
`SRC_HASH_FIX` (`bench/samv71/fw_bench/build.sh`).
The ELF hash differs between builds because the build date and paths are embedded. Relative to the code of the campaigns up to 2026-12-06,
the fixed-width paths B, D and D32 keep the Feistel halves as integers between rounds (2026-12-09), D and D32 compute
each output digit with one division, and the fixed-width paths clear only the bytes of `Q` they use (2026-12-10); the
outputs are unchanged (`results/ff1c_x86_intfix2_20261210/xcheck/`, and the board's 2^27 exhaustive runs). The x86, Pi
and board campaigns of 2026-12-10 to 2026-12-12 were measured with this code (`bench/ff1c` as of 2026-12-10, firmware
`bf634551153db8ad`). On 2026-12-15 the `GRID` command was added to `main.c`, with its vector header and two functions that
rewind the board's GMP arena between grid points (`ff1c_arena_mark`/`ff1c_arena_release`, compiled only with
`FF1C_ALLOC_ARENA`, i.e. only into the board firmware). We checked that this did not change the measured code:
recompiling the current sources on x86 with the compiler and flags of the 2026-12-10 campaign (gcc 11.4.0) gives
instruction-identical code for all 63 (-O2) and 107 (-Os) functions of the timed objects, and on the board 205 of the
207 FF1/AES/GMP functions of the 2026-12-10 image are instruction-identical (addresses normalized) to the `GRID` image;
of the other two, `__gmpn_divrem_1` differs only in one literal-pool data address and the alignment padding after it,
and `__gmp_version` is a data object. Earlier additions were checked against the campaigns
before them: AES-256 (2026-11-20) by comparing the x86 library objects with objdump (`results/ff1c_x86_sweep/host_env.txt`),
AES-CMAC (2026-12-05) by the unchanged board code sizes of all other configurations
(`results_samv71/code_size_cmac_20261205/summary.md`), and Dbit64 (2026-12-06) by the unchanged machine code of the 22
existing functions in `ff1c_sw.o` and `ff1c_sw256.o` at x86 -O2 (`bench/ff1c/README.md`).

**Not included.** GMP; the ELF/map/`.su` files (regenerate with the build scripts); the board's factory flash backup;
the board bring-up firmware `fw_test/` mentioned in `bench/samv71/README.md` (not a measurement firmware; its OLED
driver predates the I2C address whitelist of `common/oled.c`); the internal design log `WP1_DESIGN.md` named in some source comments (the methods it records
are described in this README and in the manuscript); runs that were declared invalid (a harness that kept AES contexts on the stack, and a firmware build with an
output-buffer overflow); two intermediate board builds of 2026-12-10 that ran only a smoke test before the two fixes above;
the snapshots of earlier source versions; exploratory harnesses not used in the revised manuscript.

## License

Code written for this work: MIT (`LICENSE`). Measurement data and result files under `results/` and `results_samv71/`:
CC BY 4.0 (`LICENSE-DATA.md`). Third-party files keep their own licenses: `bench/samv71/vendor/` (Apache-2.0, see the
`LICENSE.txt` in each folder). GMP and capitalone/fpe are used but not redistributed.

## Citation

See `CITATION.cff`. Until the article is published, please cite the repository and the manuscript title above.
