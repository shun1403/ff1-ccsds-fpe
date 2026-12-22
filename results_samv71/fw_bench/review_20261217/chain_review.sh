#!/bin/bash
# chain_review.sh (Pi) — 2026-12-17 재현 확인용 재실행. 논문 결과를 낸 두 펌웨어를 그대로 다시 기록하고 새 시드로 한 번씩 돈다.
#   intfix_O2.elf (sha 8fd37c0e6f6189c9, 표 7·8·9·10 의 빌드): RUN 31, EXT 31, WIDE 31
#   grid_O2.elf   (sha bc3d1d15df29e825, 그림 3 (c)(d)·표 12 보드 열의 빌드): GRID 6
# 잠금(~/BENCH_LOCK)은 전체 동안 쥔다. chain_grid.sh 와 같이 호출마다 OpenOCD 로그를 따로 grep 한다.
# 멈추려면: chain_review.sh 와 pi_runner.sh 의 PID 에 kill(SIGTERM, -9 아님). SSH 너머로 pkill -f 를 쓰지 말 것.
set -u
cd ~/samv71
if [ -e ~/BENCH_LOCK ]; then echo "[chain_review] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
echo "samv71 fw_bench chain_review pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
trap 'rm -f ~/BENCH_LOCK; sync' EXIT
export CHAIN=1
L=logs/chain_review.log
log() { echo "[chain_review] $(date '+%F %T') $*" | tee -a "$L"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)
prog() {
    local sha; sha=$(sha256sum fw/$1 | cut -c1-16)
    log "program $1 sha256 $sha (기대 $2)"
    [ "$sha" = "$2" ] || { log "sha 불일치"; return 1; }
    : > logs/chain_review.openocd.last
    "${OCD[@]}" -c "program fw/$1 verify" -c shutdown >> logs/chain_review.openocd.last 2>&1
    cat logs/chain_review.openocd.last >> logs/chain_review.openocd
    grep -q "Verified OK" logs/chain_review.openocd.last || { log "program $1 FAILED"; return 1; }
}
log "start"
if prog intfix_O2.elf 8fd37c0e6f6189c9; then
    CMD=RUN  bash pi_runner.sh campaign rv_run_O2  31 31 1500
    CMD=EXT  bash pi_runner.sh campaign rv_ext_O2  31 31 1500
    CMD=WIDE bash pi_runner.sh campaign rv_wide_O2 31 31 900
fi
if prog grid_O2.elf bc3d1d15df29e825; then
    CMD=GRID bash pi_runner.sh campaign rv_grid_O2 6 6 6000
fi
log "done"
