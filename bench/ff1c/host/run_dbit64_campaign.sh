#!/bin/bash
# run_dbit64_campaign.sh — 기수 2 의 n = 20·27·32·41·48·57·64 × [A C D D32 Dbit Dbit64 Y] (트윅 8) + Dbit64 트윅 4 (n = 41·57).
#   2026-12-06. x86 판은 results/ff1c_x86_dbit64/run_campaign.sh (같은 순서, 같은 행 형식). 이 파일은 Pi 용으로 일반화한 것.
#   방식은 run_sweep_campaign.sh 와 같다: 독립 프로세스 × N 패킷(워밍업 10,000), 호출별 clock_gettime, CPU 고정, rep 마다 모든 조합.
# 사용: OUT=<새 폴더> BIN=<host_bench 경로> PLAT=x86|pi CPU=<코어> [REPS=30] [N=100000] run_dbit64_campaign.sh
set -u
OUT=${OUT:?OUT 을 새 폴더로 지정}; BIN=${BIN:?BIN 에 host_bench 경로}; PLAT=${PLAT:?}; CPU=${CPU:?}
REPS=${REPS:-30}; N=${N:-100000}
mkdir -p "$OUT"
CSV=$OUT/raw_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
sha256sum "$BIN" > "$OUT/binaries.sha256"
echo "plat,part,opt,rep,mode,tw,radix,n,keybits,N,allocs,mean_us,median_us,sd_us,p99_us,p999_us,min_us,max_us,sink" > "$CSV"
run() {  # part rep mode tw n
    local line rc
    line=$(taskset -c "$CPU" "$BIN" "$3" "$4" "$N" "$2" 2 "$5" 128 2>/dev/null); rc=$?
    [ $rc -eq 3 ] && return 0
    [ $rc -ne 0 ] && { echo "FAIL rc=$rc: $*" >&2; return 1; }
    echo "$line" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read()))
print(','.join(['$PLAT','$1','O2','$2','$3','$4','2','$5','128',d['N'],d['allocs'],d['mean'],d['median'],d['sd'],d['p99'],d['p999'],d['min'],d['max'],d['sink']]))" >> "$CSV"
}
date '+start %F %T' >&2
for rep in $(seq 1 "$REPS"); do
    for n in 20 27 32 41 48 57 64; do
        for m in A C D D32 Dbit Dbit64 Y; do run sweep "$rep" $m 8 $n; done
    done
    for n in 41 57; do run epoch "$rep" Dbit64 4 $n; done
    date "+rep $rep done %T" >&2
done
date '+end %F %T' >&2
