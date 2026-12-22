#!/bin/bash
# run_size_probe.sh — x86·Pi 에서 구성별 코드 크기와 패킷 경로 스택을 잰다(타이밍 아님, 빌드만 하므로 다른 측정과 겹쳐도 되지만
#   x86 에서는 x86 타이밍 캠페인 중에 돌리지 말 것 — 빌드가 타이밍을 흐린다).
#   코드 크기: 구성 하나만 링크한 프로그램 − CFG_NONE (size 의 text/data/bss). GMP 는 정적(libgmp.a), libc 는 동적.
#   코드 크기(기호 합): nm -S 의 코드(T/t)·읽기 전용(R/r) 기호 크기 합 − CFG_NONE. 섹션 크기는 정렬 채움 때문에 흔들리므로
#     (Debian libgmp.a 를 정적 링크하면 배치가 몇 바이트만 바뀌어도 .text 가 최대 4 KB 달라짐) 이 값을 본다.
#   스택: size_probe_host 의 STACK(호출 직전 SP 아래를 칠한 뒤 지워진 깊이, 바닥값 256 B) − CFG_NONE 의 STACK.
# 사용: OUT=<결과 폴더> GMPA=<libgmp.a> [GMPINC=<gmp.h 폴더>] host/run_size_probe.sh
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT=$PWD
OUT=${OUT:?OUT 지정}
GMPA=${GMPA:?GMPA 지정}
GMPINC=${GMPINC:-}
mkdir -p "$OUT/build"
CSV=$OUT/code_size_stack.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite" >&2; exit 1; }
echo "plat,opt,key,cfg,text,data,bss,stack,code_syms,rodata_syms,text_minus_none,data_minus_none,bss_minus_none,stack_minus_none,code_syms_minus_none,rodata_syms_minus_none" > "$CSV"
INC=(-I "$ROOT" -I "$ROOT/host"); [ -n "$GMPINC" ] && INC+=(-I "$GMPINC")
{ uname -a; gcc --version | head -1; sha256sum "$GMPA"; } > "$OUT/env.txt"
for O in O2 Os; do
  for KB in 128 256; do
    declare -A T D B S CS RS
    for CFG in NONE AES A B C D D32 Dbit Y ctr gcm; do
      DEF=(-DCFG_$CFG); [ "$KB" = 256 ] && DEF+=(-DKB256)
      E=$OUT/build/probe_${O}_${KB}_${CFG}
      mkdir -p "$E.su"
      ( cd "$E.su" && gcc -$O -std=c11 -ffunction-sections -fdata-sections -fstack-usage "${DEF[@]}" "${INC[@]}" \
          "$ROOT/host/size_probe_host.c" "$ROOT/aes_sw.c" "$ROOT/ff1c_sw.c" "$ROOT/ff1c_sw256.c" "$ROOT/ff1c_common.c" \
          "$ROOT/ff1c_mp_sw.c" "$ROOT/ff1c_mp_sw256.c" "$ROOT/ff1c_mp_common.c" "$GMPA" -lpthread \
          -Wl,--gc-sections -Wl,-Map="$E.map" -o "$E" )
      read -r t d b < <(size "$E" | awk 'NR==2 {print $1, $2, $3}')
      st=$("$E" | sed -n 's/^STACK=\([0-9]*\).*/\1/p')
      read -r cs rs < <(nm -S --defined-only "$E" | python3 -c "
import sys
c = r = 0
for l in sys.stdin:
    f = l.split()
    if len(f) == 4 and f[2] in 'Tt': c += int(f[1], 16)
    elif len(f) == 4 and f[2] in 'Rr': r += int(f[1], 16)
print(c, r)")
      T[$CFG]=$t; D[$CFG]=$d; B[$CFG]=$b; S[$CFG]=$st; CS[$CFG]=$cs; RS[$CFG]=$rs
      echo "$(uname -m),$O,$KB,$CFG,$t,$d,$b,$st,$cs,$rs,$((t - T[NONE])),$((d - D[NONE])),$((b - B[NONE])),$((st - S[NONE])),$((cs - CS[NONE])),$((rs - RS[NONE]))" >> "$CSV"
    done
    unset T D B S CS RS
  done
done
column -s, -t "$CSV"
