#!/bin/bash
# chain.sh (Pi) — fw_bench 보드 캠페인을 무인으로 잇는다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   -O2 실행 1..30 → -Os 실행 1..30 → -O2 로 2^27 전수: D sw 8, Dbit hw 0, Dbit hw 8
# 멈추려면: pkill -f chain.sh; pkill -f pi_runner.sh; rm -f ~/BENCH_LOCK
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain.log
log() { echo "[chain] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain.openocd 2>&1 && grep -q "Verified OK" logs/chain.openocd || { log "program $1 FAILED"; return 1; }
}
log "start"
prog fw_bench_O2.elf && bash pi_runner.sh campaign camp_O2 1 30 1800
prog fw_bench_Os.elf && bash pi_runner.sh campaign camp_Os 1 30 2100
prog fw_bench_O2.elf && {
    bash pi_runner.sh one sweep_D_sw_8_O2 36000 "SWEEP D sw 8"
    bash pi_runner.sh one sweep_Dbit_hw_0_O2 7200 "SWEEP Dbit hw 0"
    bash pi_runner.sh one sweep_Dbit_hw_8_O2 7200 "SWEEP Dbit hw 8"
}
log "done"
