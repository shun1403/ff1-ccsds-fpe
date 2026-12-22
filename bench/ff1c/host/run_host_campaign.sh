#!/bin/bash
# C 이식판(bench/ff1c) 호스트 캠페인 — x86(WSL) 과 Pi 3B 공용. bench/final/run_final_campaign.sh 와 같은 방식:
#   30 독립 프로세스(rep) × 100,000 패킷, 워밍업 10,000, 호출별 clock_gettime(CLOCK_MONOTONIC), CPU 고정.
#   순서: opt → rep → [A B C D D32 Dbit Y] × 트윅 [0 8] → ctr gcm (P = 128) → conv. rep 마다 모든 조합 교차.
# 사용: OUT=<결과 폴더> CPU=<고정할 코어> BIN=<빌드 폴더 상위> run_host_campaign.sh
#   BIN 아래 x86-O2/host_bench, x86-Os/host_bench (또는 PLAT=pi 이면 pi-O2, pi-Os) 를 쓴다.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PLAT=${PLAT:-x86}
OUT=${OUT:-$HERE/../../../results/ff1c_$PLAT}
BIN=${BIN:-$HERE/../build}
CPU=${CPU:-19}; REPS=${REPS:-30}; N=${N:-100000}
mkdir -p "$OUT"
CSV=$OUT/raw_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
echo "plat,opt,rep,mode,tw,N,allocs,mean_us,median_us,sd_us,p99_us,p999_us,min_us,max_us,sink" > "$CSV"
run() {  # opt rep mode tw
  local line; line=$(taskset -c "$CPU" "$BIN/$PLAT-$1/host_bench" "$3" "$4" "$N" "$2")
  echo "$line" | python3 -c "
import sys,re; l=sys.stdin.read(); d=dict(re.findall(r'(\w+)=([^\s]+)', l))
print(','.join(['$PLAT','$1','$2','$3','$4',d['N'],d['allocs'],d['mean'],d['median'],d['sd'],d['p99'],d['p999'],d['min'],d['max'],d['sink']]))" >> "$CSV"
}
date '+start %F %T' >&2
for opt in O2 Os; do
  for rep in $(seq 1 "$REPS"); do
    for m in A B C D D32 Dbit Y; do for tw in 0 8; do run $opt "$rep" $m $tw; done; done
    for m in ctr gcm conv; do run $opt "$rep" $m 0; done
    date "+$opt rep $rep done %T" >&2
  done
done
date '+end %F %T' >&2
