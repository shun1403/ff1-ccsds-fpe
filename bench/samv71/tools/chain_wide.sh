#!/bin/bash
# chain_wide.sh (Pi) — WIDE 캠페인(2026-12-06, 카운터 은닉 41·57비트와 경로 지침의 보드 점)을 무인으로 돌린다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   -O2 실행 1..${RUNS:-30}. 1 회 시간은 QUICKW 로 어림해 시간제한(${TLIM:-2400} s)을 정한다. -Os 는 재지 않는다.
#   펌웨어: ~/samv71/fw/wide_O2.elf (src_hash 는 로그 ENV 줄에 남는다). chain_ext.sh 와 같이 호출마다 OpenOCD 로그를 따로 grep 한다.
# 멈추려면: chain_wide.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것(자기 자신이 걸림).
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_wide] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_wide pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_wide.log
log() { echo "[chain_wide] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    : > logs/chain_wide.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_wide.openocd.last 2>&1
    cat logs/chain_wide.openocd.last >> logs/chain_wide.openocd
    grep -q "Verified OK" logs/chain_wide.openocd.last || { log "program $1 FAILED"; return 1; }
}
log "start"
prog wide_O2.elf && CMD=WIDE bash pi_runner.sh campaign wide_O2 1 "${RUNS:-30}" "${TLIM:-2400}"
log "done"
