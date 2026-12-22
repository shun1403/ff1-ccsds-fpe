#!/bin/bash
# build_probe.sh — 구성별 코드 크기(구성 하나만 링크한 펌웨어 − CFG_NONE 펌웨어). -O2·-Os × 소프트웨어·하드웨어 AES.
#   bench/samv71/size_probe/build_probe.sh  → results_samv71/code_size/code_size.csv, probe_*.map, *.su
# 섹션: .text(코드 + 읽기 전용 상수, 이 링커 스크립트는 .rodata 를 .text 에 넣는다), .data, .bss(정적 RAM, 스택·힙 영역 제외)
# GMP 구성(A·C·Y)은 GMP 함수와, 기본 할당 함수 때문에 딸려 오는 newlib malloc 이 함께 들어간다. 할당 영역은 1 KB(FF1C_ALLOC_ARENA).
# 2026-11-20: 키 128·256 둘 다(KB256), hw 에는 주변장치 GCM 모드(gcmhw) 추가. 기존 결과를 덮지 않게 CSV 가 있으면 멈춘다(OUT 을 새로).
# 2026-12-05: AES-CMAC(cmac, 서브키 초기화 + 128 B 태그) 추가 → OUT=results_samv71/code_size_cmac_20261205
# 2026-12-06: Dbit64(n = 57, 트윅 4) 추가. OPTS·KBS·PROBE_CFGS 로 일부만 잴 수 있다(기본은 전부, 예전과 같음)
#   예: OPTS="O2 Os" KBS=128 PROBE_CFGS="NONE AES Dbit Dbit64" OUT=results_samv71/code_size_dbit64_20261206 build_probe.sh
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TC=${TC:-$HOME/opt/arm-gnu-toolchain-14.2.rel1-x86_64-arm-none-eabi/bin}
V=$HERE/../vendor
DFP=$V/dfp_4.13.257/samv71b
FF1C=$HERE/../../ff1c
FWB=$HERE/../fw_bench
ROOT=$(cd "$HERE/../../.." && pwd)
OUT=${OUT:-$ROOT/results_samv71/code_size}
mkdir -p "$OUT/build"
CSV=$OUT/code_size.csv
[ -e "$CSV" ] && { echo "$CSV exists — refuse to overwrite (set OUT)" >&2; exit 1; }
echo "opt,key,aes,cfg,text,data,bss,text_minus_none,data_minus_none,bss_minus_none" > "$CSV"
for O in ${OPTS:-O2 Os}; do
  GMP=$HOME/opt/gmp-6.3.0-cm7-$O
  for KB in ${KBS:-128 256}; do
  for AES in sw hw; do
    declare -A T D B
    if [ -n "${PROBE_CFGS:-}" ]; then read -r -a CFGS <<< "$PROBE_CFGS"; else CFGS=(NONE AES A B C D D32 Dbit Dbit64 Y ctr gcm cmac); [ "$AES" = hw ] && CFGS+=(gcmhw); fi
    for CFG in "${CFGS[@]}"; do
      EXTRA=()
      [ "$AES" = hw ] && EXTRA=(-DPROBE_HW "$FWB/aes_hw.c" "$FWB/ff1c_hw.c" "$FWB/ff1c_hw256.c")
      [ "$KB" = 256 ] && EXTRA+=(-DKB256)
      E=$OUT/build/probe_${O}_${KB}_${AES}_${CFG}.elf
      mkdir -p "$OUT/build/su_${O}_${KB}_${AES}_${CFG}"
      ( cd "$OUT/build/su_${O}_${KB}_${AES}_${CFG}" && "$TC/arm-none-eabi-gcc" -mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard -$O -std=gnu11 \
          -ffunction-sections -fdata-sections -fstack-usage -D__SAMV71Q21B__ -DFF1C_ALLOC_ARENA=1024 -DCFG_$CFG \
          -I"$FWB" -I"$FF1C" -I"$GMP/include" -I"$DFP/include" -I"$V/cmsis_5.9.0" \
          "$HERE/probe.c" "${EXTRA[@]}" "$FF1C/aes_sw.c" "$FF1C/ff1c_sw.c" "$FF1C/ff1c_sw256.c" "$FF1C/ff1c_common.c" \
          "$FF1C/ff1c_mp_sw.c" "$FF1C/ff1c_mp_sw256.c" "$FF1C/ff1c_mp_common.c" \
          "$DFP/gcc/gcc/startup_samv71q21b.c" "$DFP/gcc/system_samv71q21b.c" "$GMP/lib/libgmp.a" \
          -T"$DFP/gcc/gcc/samv71q21b_flash.ld" -Wl,--defsym=RAM_ORIGIN=0x20400000 -Wl,--defsym=RAM_LENGTH=0x60000 \
          -Wl,--defsym=STACK_SIZE=0x400 -Wl,--defsym=HEAP_SIZE=0 \
          -Wl,--gc-sections -Wl,-Map="${E%.elf}.map" --specs=nano.specs --specs=nosys.specs -o "$E" 2>&1 \
          | grep -v -E "is not implemented and will always fail|RWX|_close_r|_lseek_r|_read_r|_write_r|_fstat_r|_isatty_r|_getpid_r|_kill_r|libc_a-|In function" || true )
      read -r t d b < <("$TC/arm-none-eabi-size" "$E" | awk 'NR==2 {print $1, $2, $3}')
      T[$CFG]=$t; D[$CFG]=$d; B[$CFG]=$b
      echo "$O,$KB,$AES,$CFG,$t,$d,$b,$((t - T[NONE])),$((d - D[NONE])),$((b - B[NONE]))" >> "$CSV"
    done
    unset T D B
  done
  done
done
column -s, -t "$CSV"
