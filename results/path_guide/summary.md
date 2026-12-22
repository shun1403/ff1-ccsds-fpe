# 경로 선택 지침 — 스윕·보드 결과 정리 (기존 측정에서 계산)

스크립트: `compute_path_guide.py`. 법 M = radix^⌈n/2⌉. 가장 빠른 구성은 A·C·D·D32·Dbit·Y 가운데 평균 시간이 가장 짧은 것.
속도비 = Yang et al. 시간 / 그 구간에서 고른 고정폭 경로의 시간 (1 보다 크면 고정폭이 빠름).

## x86 (`results/ff1c_x86_sweep/summary.csv`, 점 66 개)

| 구간 | 점 | 가장 빠른 구성의 개수 | 고정폭이 가장 빠른 점 | Yang/고정폭 최선 (고정폭이 다룰 수 있는 점) | 예외 |
|---|---|---|---|---|---|
| 기수 2, 20 ≤ n ≤ 32 | 3 | 비트 묶음 3 | 3 / 3 | 1.36–1.39 | — |
| 그 밖, 법 ≤ 2^24 | 19 | uint32 18, Yang et al. 1 | 18 / 19 | 0.89–1.13 | r2 n48 (Yang et al.) |
| 2^24 < 법 ≤ 2^56 | 34 | Yang et al. 28, uint64 6 | 6 / 34 | 0.62–1.11 | r2 n64 (Yang et al.); r2 n80 (Yang et al.); r2 n96 (Yang et al.); r2 n112 (Yang et al.); r8 n18 (Yang et al.); r8 n24 (Yang et al.); r8 n30 (Yang et al.); r8 n36 (Yang et al.); r10 n16 (Yang et al.); r10 n20 (Yang et al.); r10 n24 (Yang et al.); r10 n28 (Yang et al.); r10 n32 (Yang et al.); r16 n20 (Yang et al.); r16 n24 (Yang et al.); r16 n28 (Yang et al.); r26 n16 (Yang et al.); r26 n20 (Yang et al.); r26 n22 (Yang et al.); r36 n16 (Yang et al.); r36 n20 (Yang et al.); r62 n12 (Yang et al.); r62 n16 (Yang et al.); r62 n18 (Yang et al.); r64 n12 (Yang et al.); r64 n16 (Yang et al.); r64 n18 (Yang et al.); r256 n10 (Yang et al.) |
| 법 > 2^56 | 10 | Yang et al. 10 | 0 / 10 | — | — |

## Pi 3B (`results/ff1c_pi_sweep/summary.csv`, 점 66 개)

| 구간 | 점 | 가장 빠른 구성의 개수 | 고정폭이 가장 빠른 점 | Yang/고정폭 최선 (고정폭이 다룰 수 있는 점) | 예외 |
|---|---|---|---|---|---|
| 기수 2, 20 ≤ n ≤ 32 | 3 | 비트 묶음 3 | 3 / 3 | 1.34–1.35 | — |
| 그 밖, 법 ≤ 2^24 | 19 | uint32 19 | 19 / 19 | 1.17–1.26 | — |
| 2^24 < 법 ≤ 2^56 | 34 | uint64 34 | 34 / 34 | 1.02–1.31 | — |
| 법 > 2^56 | 10 | Yang et al. 10 | 0 / 10 | — | — |

## 보드 (SAM V71, 기수 2, n = 27 만; `results_samv71/fw_bench/campaign_20261110/summary.csv`, -O2, warm)

| AES | Dbit | D32 | D | Y | Y/Dbit | Y/D32 | D/Y |
|---|---|---|---|---|---|---|---|
| hw | 13.1 | 27.4 | 74.1 | 58.1 | 4.44 | 2.12 | 1.27 |
| sw | 120.0 | 133.0 | 182.4 | 168.5 | 1.40 | 1.27 | 1.08 |
