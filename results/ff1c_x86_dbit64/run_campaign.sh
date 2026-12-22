#!/bin/bash
# run_campaign.sh — 기수 2 의 n = 20·27·32·41·48·57·64 에서 [A C D D32 Dbit Dbit64 Y] 의 호출별 시간 (x86, -O2, 트윅 8 B, AES-128).
#   + Dbit64 의 트윅 4 B(에포크 트윅 길이) at n = 41·57.  2026-12-06, 카운터 은닉(41·57비트)과 경로 지침 표 첫 줄(비트 묶음 n ≤ 64) 용.
#   방식은 bench/ff1c/host/run_sweep_campaign.sh 와 같다: 독립 프로세스 × N 패킷(워밍업 10,000), 호출별 clock_gettime, CPU 고정, rep 마다 모든 조합.
#   틀은 build/x86v3-O2 (run_ab.sh 로 11-20 틀과 같은 값을 내는지 먼저 확인).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$HERE/../..
BIN=$ROOT/bench/ff1c/build/x86v3-O2/host_bench
CPU=${CPU:-19}; REPS=${REPS:-30}; N=${N:-100000}
CSV=$HERE/raw_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
sha256sum "$BIN" > "$HERE/binaries.sha256"
echo "plat,part,opt,rep,mode,tw,radix,n,keybits,N,allocs,mean_us,median_us,sd_us,p99_us,p999_us,min_us,max_us,sink" > "$CSV"
run() {  # part rep mode tw n
    local line rc
    line=$(taskset -c "$CPU" "$BIN" "$3" "$4" "$N" "$2" 2 "$5" 128 2>/dev/null); rc=$?
    [ $rc -eq 3 ] && return 0
    [ $rc -ne 0 ] && { echo "FAIL rc=$rc: $*" >&2; return 1; }
    echo "$line" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read()))
print(','.join(['x86','$1','O2','$2','$3','$4','2','$5','128',d['N'],d['allocs'],d['mean'],d['median'],d['sd'],d['p99'],d['p999'],d['min'],d['max'],d['sink']]))" >> "$CSV"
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
