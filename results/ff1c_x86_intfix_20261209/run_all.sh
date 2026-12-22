#!/bin/bash
# run_all.sh — 2026-12-09: uint64·uint32·B 경로가 반쪽을 정수로 두도록 고친 bench/ff1c 로 x86 캠페인 세 개를 차례로 다시 잰다.
#   main   = bench/ff1c/host/run_host_campaign.sh  (11-10 results/ff1c_x86 와 같은 절차: -O2·-Os, 30 rep × 100,000, 7 구성 × 트윅 0·8, ctr·gcm·conv)
#   dbit64 = bench/ff1c/host/run_dbit64_campaign.sh (12-06 results/ff1c_x86_dbit64 와 같은 절차: 기수 2, n = 20…64)
#   sweep  = bench/ff1c/host/run_sweep_campaign.sh  (11-20 results/ff1c_x86_sweep 와 같은 절차: 66 점 스윕 + AES-256 요인)
# 세 캠페인 모두 같은 틀 bench/ff1c/build/intfix_20261209/x86-{O2,Os}/host_bench (host_bench.c 는 그대로, 라이브러리만 고친 판).
# 바뀌지 않은 구성(A, C, Y, Dbit, Dbit64, CTR, GCM)의 값이 옛 캠페인과 같은지가 틀의 확인이다. 타이밍이므로 다른 무거운 일과 함께 돌리지 않는다.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$HERE/../..
H=$ROOT/bench/ff1c/host; BIN=$ROOT/bench/ff1c/build/intfix_20261209
export CPU=19
date '+all start %F %T'
OUT=$HERE/main PLAT=x86 BIN=$BIN bash $H/run_host_campaign.sh 2> $HERE/main.log; echo "main rc=$?"
mkdir -p $HERE/dbit64
OUT=$HERE/dbit64 PLAT=x86 BIN=$BIN/x86-O2/host_bench bash $H/run_dbit64_campaign.sh 2> $HERE/dbit64.log; echo "dbit64 rc=$?"
OUT=$HERE/sweep PLAT=x86 BIN=$BIN bash $H/run_sweep_campaign.sh 2> $HERE/sweep.log; echo "sweep rc=$?"
date '+all end %F %T'
