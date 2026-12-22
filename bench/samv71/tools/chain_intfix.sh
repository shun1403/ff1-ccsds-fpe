#!/bin/bash
# chain_intfix.sh (Pi) — B·D·D32 가 Feistel 반쪽을 정수로 유지하도록 고친 뒤의 보드 재측정(2026-12-10)을 무인으로 돌린다. 잠금(~/BENCH_LOCK)은 전체 동안 쥔다.
#   1. 고치기 전 빌드(fw/wide_O2.elf, src 9f6c0afdb4191c81)로 RUN 1..3 (같은 세대 대조)
#   2. 새 -O2 RUN 1..30   3. WIDE 1..30   4. EXT 1..10   5. 새 -Os RUN 1..30   6. SWEEP D32 hw 8, SWEEP D sw 8
#   펌웨어: fw/intfix_O2.elf, fw/intfix_Os.elf (src 11348ef5780a7be4). chain_ext.sh 처럼 호출마다 OpenOCD 로그를 따로 grep 한다.
#   STEPS 로 일부만 돌릴 수 있다(기본 "ab runO2 wide ext runOs sweep").
# 멈추려면: chain_intfix.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것(자기 자신이 걸림).
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_intfix] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_intfix pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_intfix.log
log() { echo "[chain_intfix] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    log "program $1 sha256 $(sha256sum fw/$1 | cut -c1-16)"
    : > logs/chain_intfix.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_intfix.openocd.last 2>&1
    cat logs/chain_intfix.openocd.last >> logs/chain_intfix.openocd
    grep -q "Verified OK" logs/chain_intfix.openocd.last || { log "program $1 FAILED"; return 1; }
}
has() { case " ${STEPS:-ab runO2 wide ext runOs sweep} " in *" $1 "*) return 0;; esac; return 1; }
log "start (steps: ${STEPS:-ab runO2 wide ext runOs sweep})"
if has ab;    then prog wide_O2.elf   && bash pi_runner.sh campaign abold_O2 1 3 1800; fi
if has runO2; then prog intfix_O2.elf && bash pi_runner.sh campaign intfix_O2 1 30 1800; fi
if has wide;  then prog intfix_O2.elf && CMD=WIDE bash pi_runner.sh campaign intfix_wide_O2 1 30 2400; fi
if has ext;   then prog intfix_O2.elf && CMD=EXT bash pi_runner.sh campaign intfix_ext_O2 1 10 2400; fi
if has runOs; then prog intfix_Os.elf && bash pi_runner.sh campaign intfix_Os 1 30 2100; fi
if has sweep; then prog intfix_O2.elf && {
    bash pi_runner.sh one intfix_sweep_D32_hw_8_O2 14400 "SWEEP D32 hw 8"
    bash pi_runner.sh one intfix_sweep_D_sw_8_O2 36000 "SWEEP D sw 8"
}; fi
log "done"
