#!/bin/bash
# chain_yk.sh (Pi) — YK 실행(2026-12-18, 청크 상수를 세션에서 계산하는 Yang 구현 Yk 와 Y 의 차이 확인): GRID 와 같은 점·절차로 Y·Yk·D 를 잰다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   -O2 실행 1..${RUNS:-3}. 1 회 시간은 QUICKYK × 50 으로 어림해 시간제한(TLIM s, 꼭 줄 것)을 정한다.
#   펌웨어: ~/samv71/fw/yk_O2.elf (XDEF=-DFF1C_YK TAG=_yk 빌드). chain_ext.sh 와 같이 호출마다 OpenOCD 로그를 따로 grep 한다.
# 멈추려면: chain_yk.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것(자기 자신이 걸림).
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_yk] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_yk pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_yk.log
log() { echo "[chain_yk] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    : > logs/chain_yk.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_yk.openocd.last 2>&1
    cat logs/chain_yk.openocd.last >> logs/chain_yk.openocd
    grep -q "Verified OK" logs/chain_yk.openocd.last || { log "program $1 FAILED"; return 1; }
}
log "start"
prog yk_O2.elf && CMD=YK bash pi_runner.sh campaign yk_O2 1 "${RUNS:-3}" "${TLIM:?TLIM 을 QUICKYK 로 어림해 줄 것}"
log "done"
