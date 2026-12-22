#!/bin/bash
# run_yk_campaign.sh — (2026-12-18) Y 와 Yk(청크 상수를 세션에서 계산한 Y), D 를 같은 빌드에서 잰다. x86 전용.
#   방식은 run_sweep_campaign.sh 의 스윕과 같다: -O2, 트윅 8 B, AES-128, 독립 프로세스 × N 패킷(워밍업 10,000), CPU 고정,
#   rep 마다 모든 (점, 구성) 을 교차. 점 = sweep_grid.txt + 기수 2 n = 41·57 (보드 YK 와 같음).
# 사용: OUT=<새 폴더> BIN=<FF1C_YK 로 빌드한 host_bench> [CPU=19] [REPS=5] [N=100000] run_yk_campaign.sh
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
OUT=${OUT:?OUT 을 새 폴더로 지정}
BIN=${BIN:?BIN 을 FF1C_YK 빌드의 host_bench 로 지정}
CPU=${CPU:-19}; REPS=${REPS:-5}; N=${N:-100000}
GRID=$HERE/sweep_grid.txt
mkdir -p "$OUT"
CSV=$OUT/raw_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
echo "rep,mode,tw,radix,n,N,allocs,mean_us,median_us,sd_us,p99_us,p999_us,min_us,max_us,sink" > "$CSV"
cp "$GRID" "$OUT/sweep_grid.txt"
sha256sum "$BIN" > "$OUT/binary.sha256"
run() {  # rep mode radix n
    local line rc
    line=$(taskset -c "$CPU" "$BIN" "$2" 8 "$N" "$1" "$3" "$4" 128 2>/dev/null); rc=$?
    [ $rc -eq 3 ] && return 0
    [ $rc -ne 0 ] && { echo "FAIL rc=$rc: $*" >&2; return 1; }
    echo "$line" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read()))
print(','.join(['$1','$2','8','$3','$4',d['N'],d['allocs'],d['mean'],d['median'],d['sd'],d['p99'],d['p999'],d['min'],d['max'],d['sink']]))" >> "$CSV"
}
POINTS="$(grep -v '^#' "$GRID" | awk -F: 'NF==2 { n=split($2, a, " "); for (i=1;i<=n;i++) print $1 ":" a[i] }') 2:41 2:57"
date '+start %F %T' >&2
for rep in $(seq 1 "$REPS"); do
    for p in $POINTS; do r=${p%%:*}; n=${p##*:}
        for m in Y Yk D; do run "$rep" $m "$r" "$n"; done
    done
    date "+rep $rep done %T" >&2
done
date '+end %F %T' >&2
