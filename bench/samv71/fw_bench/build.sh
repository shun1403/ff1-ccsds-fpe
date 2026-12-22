#!/bin/bash
# fw_bench 빌드(WSL). Arm GNU Toolchain 14.2.Rel1, Cortex-M7 FPv5-D16 hard-float, GMP 6.3.0(같은 최적화 수준으로 크로스 빌드한 것).
#   OPT=-O2 ./build.sh  |  OPT=-Os ./build.sh      → build/fw_bench_O2.elf, build/fw_bench_Os.elf
# 링커: DFP 스크립트의 RAM 기본값을 덮어쓰고(../README.md 의 '주의' 참고) 스택은 32 KB(스택 칠하기 여유).
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
TC=${TC:-$HOME/opt/arm-gnu-toolchain-14.2.rel1-x86_64-arm-none-eabi/bin}
OPT=${OPT:--O2}
# (2026-12-18) XDEF: 추가 -D 정의(예: -DFF1C_YK), TAG: 출력 이름 접미사(예: _yk → fw_bench_yk_O2.elf). 비우면 예전과 같다.
#   검증용: BUILD_DATE_FIX, SRC_HASH_FIX 를 주면 펌웨어에 박히는 날짜·src_hash 문자열을 그 값으로 둔다(옛 빌드와 플래시 이미지 대조).
XDEF=${XDEF:-}
TAG=${TAG:-}
O=${OPT#-}
V=$HERE/../vendor
DFP=$V/dfp_4.13.257/samv71b
FF1C=$HERE/../../ff1c
CMN=$HERE/../common
GMP=$HOME/opt/gmp-6.3.0-cm7-$O
OUT=$HERE/build
mkdir -p "$OUT"
SRCS=("$HERE/main.c" "$HERE/aes_hw.c" "$HERE/ff1c_hw.c" "$HERE/ff1c_hw256.c" "$CMN/board.c" "$CMN/oled.c"
      "$FF1C/aes_sw.c" "$FF1C/ff1c_sw.c" "$FF1C/ff1c_sw256.c" "$FF1C/ff1c_common.c" "$FF1C/ff1c_mp_sw.c" "$FF1C/ff1c_mp_sw256.c" "$FF1C/ff1c_mp_common.c"
      "$DFP/gcc/gcc/startup_samv71q21b.c" "$DFP/gcc/system_samv71q21b.c")
SRC_HASH=$(cat "${SRCS[@]}" "$FF1C"/*.h "$FF1C"/*.inc "$HERE"/*.h "$CMN"/*.h | sha256sum | cut -c1-16)
SRC_HASH=${SRC_HASH_FIX:-$SRC_HASH}
BDATE=${BUILD_DATE_FIX:-$(date +%F)}
CFLAGS=(-mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard "$OPT" -g3 -std=gnu11 -Wall -Wextra
        -ffunction-sections -fdata-sections -fstack-usage -D__SAMV71Q21B__ -DFF1C_ALLOC_ARENA=16384
        "-DBUILD_DATE=\"$BDATE\"" "-DBUILD_OPT=\"$OPT\"" "-DSRC_HASH=\"$SRC_HASH\""
        -I"$HERE" -I"$CMN" -I"$FF1C" -I"$GMP/include" -I"$DFP/include" -I"$V/cmsis_5.9.0" $XDEF)
LDFLAGS=(-T"$DFP/gcc/gcc/samv71q21b_flash.ld"
         -Wl,--defsym=RAM_ORIGIN=0x20400000 -Wl,--defsym=RAM_LENGTH=0x60000 -Wl,--defsym=STACK_SIZE=0x8000
         -Wl,--gc-sections -Wl,-Map="$OUT/fw_bench${TAG}_$O.map" --specs=nano.specs --specs=nosys.specs)
mkdir -p "$OUT/su${TAG}_$O"
( cd "$OUT/su${TAG}_$O" && "$TC/arm-none-eabi-gcc" "${CFLAGS[@]}" "${SRCS[@]}" "$GMP/lib/libgmp.a" "${LDFLAGS[@]}" -o "$OUT/fw_bench${TAG}_$O.elf" )
"$TC/arm-none-eabi-size" "$OUT/fw_bench${TAG}_$O.elf"
sha256sum "$OUT/fw_bench${TAG}_$O.elf" | cut -c1-16
echo "src_hash $SRC_HASH"
