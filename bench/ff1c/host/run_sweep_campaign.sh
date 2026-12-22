#!/bin/bash
# run_sweep_campaign.sh — radix·n 스윕(심사 R2-C1c) + AES-256 요인 비교(CCSDS 352.0-B-2 256비트 키) 캠페인. x86·Pi 공용.
#   방식은 run_host_campaign.sh 와 같다: 독립 프로세스 × N 패킷(워밍업 10,000), 호출별 clock_gettime, CPU 고정, rep 마다 모든 조합 교차.
#   (1) 스윕: -O2, 트윅 8 B, 격자 host/sweep_grid.txt 의 모든 (radix, n) × [A C D D32 Dbit Y] (지원하지 않는 조합은 건너뜀, 종료 코드 3)
#   (2) AES-256: -O2·-Os, radix 2 n=27, [A B C D D32 Dbit Y] × 트윅 [0 8] × 키 [128 256], ctr·gcm × 키 [128 256]
#       (AES-128 도 같은 캠페인에서 다시 재어 같은 날 비교가 되게 한다)
# 사용: OUT=<새 결과 폴더> CPU=<코어> BIN=<빌드 폴더 상위> [PLAT=x86|pi] [REPS=30] [N=100000] [PARTS="sweep aes256"] run_sweep_campaign.sh
#   BIN 아래 <PLAT>v2-O2/host_bench, <PLAT>v2-Os/host_bench 를 쓴다.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
PLAT=${PLAT:-x86}
OUT=${OUT:?OUT 을 새 폴더로 지정}
BIN=${BIN:-$HERE/../build}
CPU=${CPU:-19}; REPS=${REPS:-30}; N=${N:-100000}; PARTS=${PARTS:-"sweep aes256"}
GRID=$HERE/sweep_grid.txt
mkdir -p "$OUT"
CSV=$OUT/raw_runs.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
echo "plat,part,opt,rep,mode,tw,radix,n,keybits,N,allocs,mean_us,median_us,sd_us,p99_us,p999_us,min_us,max_us,sink" > "$CSV"
cp "$GRID" "$OUT/sweep_grid.txt"
sha256sum "$BIN/$PLAT"v2-O2/host_bench "$BIN/$PLAT"v2-Os/host_bench > "$OUT/binaries.sha256"
run() {  # part opt rep mode tw radix n keybits
    local line rc
    line=$(taskset -c "$CPU" "$BIN/${PLAT}v2-$2/host_bench" "$4" "$5" "$N" "$3" "$6" "$7" "$8" 2>/dev/null); rc=$?
    [ $rc -eq 3 ] && return 0            # 이 radix·n 을 지원하지 않는 구성
    [ $rc -ne 0 ] && { echo "FAIL rc=$rc: $*" >&2; return 1; }
    echo "$line" | python3 -c "
import sys,re; l=sys.stdin.read(); d=dict(re.findall(r'(\w+)=([^\s]+)', l))
print(','.join(['$PLAT','$1','$2','$3','$4','$5','$6','$7','$8',d['N'],d['allocs'],d['mean'],d['median'],d['sd'],d['p99'],d['p999'],d['min'],d['max'],d['sink']]))" >> "$CSV"
}
POINTS=$(grep -v '^#' "$GRID" | awk -F: 'NF==2 { n=split($2, a, " "); for (i=1;i<=n;i++) print $1 ":" a[i] }')
date '+start %F %T' >&2
for rep in $(seq 1 "$REPS"); do
    case " $PARTS " in *" sweep "*)
        for p in $POINTS; do r=${p%%:*}; n=${p##*:}
            for m in A C D D32 Dbit Y; do run sweep O2 "$rep" $m 8 "$r" "$n" 128; done
        done
        date "+sweep rep $rep done %T" >&2 ;;
    esac
    case " $PARTS " in *" aes256 "*)
        for opt in O2 Os; do
            for kb in 128 256; do
                for m in A B C D D32 Dbit Y; do for tw in 0 8; do run aes256 $opt "$rep" $m $tw 2 27 $kb; done; done
                for m in ctr gcm; do run aes256 $opt "$rep" $m 0 2 27 $kb; done
            done
        done
        date "+aes256 rep $rep done %T" >&2 ;;
    esac
done
date '+end %F %T' >&2
