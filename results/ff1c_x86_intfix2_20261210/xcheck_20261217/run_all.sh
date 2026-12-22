#!/bin/bash
# 2026-12-17: 깨끗한 빌드에서 정확성 게이트를 모두 다시 돈다 (타이밍 아님).
cd "$(dirname "$0")"
GMP=$HOME/opt/gmp-6.3.0-x86_64
exec > build.log 2>&1
set -x
for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common; do
  gcc -O2 -std=c99 -Wall -Wextra -Wpedantic -I $GMP/include -c ../../$f.c -o $f.o || exit 1; done
g++ -O2 -std=c++17 -Wall -I $GMP/include -I ../../../../src/applications/model -I ../../../review_v3 \
  -I ../../../review_v2 -I ../../../review_v1 -I ../../../fair_v2 ../../test/xcheck.cc *.o $GMP/lib/libgmp.a \
  -o xcheck -lcrypto -lpthread || exit 1
set +x
sha256sum ../../ff1_fast.inc ../../ff1_mp.inc ../../aead.inc ../../aes_sw.c > src.sha
for c in "kat" "kat256" "random 100000" "random256 100000" "grid 2000 ../../host/sweep_grid.txt" "dbit64 10000" "full 12" "fullmp 12" "fulldbit64 12"; do
  n=$(echo $c | cut -d' ' -f1); echo "=== $c $(date +%T)" >> gate.log; s=$(date +%s.%N)
  ./xcheck $c > $n.log 2>&1; rc=$?; echo "rc=$rc $(echo "$(date +%s.%N) - $s" | bc) s" >> gate.log
done
./xcheck vectors > vectors.h; ./xcheck vectorswide > vectors_wide.h; ./xcheck vectorsgrid ../../host/sweep_grid.txt > vectors_grid.h
for p in "vectors.h ff1c_vectors.h" "vectors_wide.h ff1c_vectors_wide.h" "vectors_grid.h ff1c_vectors_grid.h"; do
  set -- $p; if cmp -s $1 ../../../samv71/fw_bench/$2; then echo "SAME $2" >> gate.log; else echo "DIFF $2" >> gate.log; fi; done
./xcheck dbit64dump 30 | python3 ../../test/dbit64_pycmp.py > pycmp.log 2>&1; echo "pycmp rc=$?" >> gate.log
echo "ALLDONE $(date +%T)" >> gate.log
