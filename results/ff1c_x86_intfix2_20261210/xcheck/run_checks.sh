#!/bin/bash
cd "$(dirname "$0")"
for c in "kat" "random 100000" "kat256" "random256 100000" "grid 2000 ../../host/sweep_grid.txt" "dbit64 10000" "full 12"; do
  n=$(echo $c | cut -d' ' -f1); echo "=== $c $(date +%T)" >> gate.log; s=$(date +%s.%N)
  ./xcheck $c > $n.log 2>&1; rc=$?; echo "rc=$rc $(echo "$(date +%s.%N) - $s" | bc) s" >> gate.log
done
echo "ALLDONE $(date +%T)" >> gate.log
