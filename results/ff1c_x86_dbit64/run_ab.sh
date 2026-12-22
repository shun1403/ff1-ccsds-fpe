#!/bin/bash
# run_ab.sh — 새 측정 틀(build/x86v3-O2, Dbit64 모드 추가) 과 11-20 스윕 틀(build/x86v2-O2, results/ff1c_x86_sweep 의 바이너리)을
# 같은 코어에서 번갈아 돌려, 기존 구성의 값이 같은지(평균 ±3 %, sink 같음) 먼저 본다. 2026-12-06.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$HERE/../..
OLD=$ROOT/bench/ff1c/build/x86v2-O2/host_bench; NEW=$ROOT/bench/ff1c/build/x86v3-O2/host_bench
CPU=${CPU:-19}; REPS=${REPS:-10}; N=${N:-100000}
CSV=$HERE/ab_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists" >&2; exit 1; }
sha256sum "$OLD" "$NEW" > "$HERE/ab_binaries.sha256"
echo "rep,bin,mode,tw,radix,n,mean_us,median_us,sink" > "$CSV"
CFGS="A:2:27 C:2:27 D:2:27 D32:2:27 Dbit:2:27 Y:2:27 D:2:48 D32:2:48 Y:2:48 A:2:64 D:2:64 Y:2:64 D:10:12 Y:10:30"
date '+start %F %T' >&2
for rep in $(seq 1 "$REPS"); do
  for c in $CFGS; do IFS=: read m r n <<< "$c"
    for b in old new; do
      [ $b = old ] && X=$OLD || X=$NEW
      # 구성 순서는 rep 마다 뒤집는다(아래 CFGS=…tac). 한 구성 안에서는 늘 old → new 순서다.
      line=$(taskset -c "$CPU" "$X" "$m" 8 "$N" "$rep" "$r" "$n" 128) || { echo "FAIL $b $c" >&2; continue; }
      echo "$line" | python3 -c "
import sys,re; d=dict(re.findall(r'(\w+)=([^\s]+)', sys.stdin.read()))
print(','.join(['$rep','$b','$m','8','$r','$n',d['mean'],d['median'],d['sink']]))" >> "$CSV"
    done
  done
  CFGS=$(echo $CFGS | tr ' ' '\n' | tac | tr '\n' ' ')
  date "+rep $rep done %T" >&2
done
date '+end %F %T' >&2
