# 보드 재실행 (재현 확인, 2026-12-17)

논문의 보드 숫자가 다시 돌려도 나오는지 확인하려고, 원래 펌웨어를 다시 올려 한 번씩(새 run 번호) 돌렸다.
논문 값은 원래 캠페인 값 그대로다.

- 체인: `chain_review.sh` (Pi 에서, BENCH_LOCK 잡음). 16:56:59 시작, 18:50:36 끝. throttled 0x0 내내.
- 펌웨어: `intfix_O2.elf` sha256 8fd37c0e6f6189c9 → RUN 31, EXT 31, WIDE 31; `grid_O2.elf` bc3d1d15df29e825 → GRID 6 (TLIM 6000).
  현재 소스로 다시 빌드한 플래시 이미지(`objcopy -O binary`)가 이 두 ELF 와 같음을 확인함.
- 정확성: GATE 모두 PASS, FAIL 0, END mismatch=0 (네 번 모두), allocs 0, lost 0.
  (chk=later 는 CTR/GCM/CMAC 처럼 GATE 에서 따로 검사하는 구성.)

## 원래 평균과의 차이 (`compare.py` → `compare.out`)

| 실행 | 비교 대상 | 구성 수 | |차이| 최대 | 중앙 | >1 % |
|---|---|---|---|---|---|
| RUN 31 | `intfix_20261210/run_O2` (30회) | 50 | 0.73 % | 0.01 % | 0 |
| EXT 31 | `intfix_20261210/ext_O2` | 66 | 0.96 % | 0.01 % | 0 |
| WIDE 31 | `intfix_20261210/wide_O2` | 30 | 0.47 % | 0.02 % | 0 |
| GRID 6 | `grid_20261215` (5회) | 338 | 1.05 % | 0.03 % | 1 (Y_r2n41 hw −1.05 %) |

GRID: 가장 빠른 경로가 hw·sw 모든 점에서 원래와 같다. Y/D hw 1.065–1.917, sw 1.028–1.212 (원래 1.07–1.92, 1.03–1.21), D<Y 모든 점.
