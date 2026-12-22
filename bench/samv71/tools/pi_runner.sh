#!/bin/bash
# Pi 에서 실행: SAMV71 측정 펌웨어(fw_bench)를 리셋하고 READY 를 기다린 뒤 명령을 보내 결과를 모은다.
#   pi_runner.sh one <이름> <시간제한 s> "<명령>"            예: one quick_O2 600 "QUICK 0"
#   pi_runner.sh campaign <이름> <첫 실행> <끝 실행> <실행당 시간제한 s>   실행마다 리셋 → "RUN r" (CMD=EXT 이면 "EXT r")
# 로그: ~/samv71/logs/<이름>.serial (보드 출력 전체), <이름>.runner (Pi 상태·진행). ~/BENCH_LOCK 으로 다른 측정과 겹치지 않게 한다.
set -u
cd ~/samv71
MODE=$1; NAME=$2
L=logs/$NAME
mkdir -p logs
# CHAIN=1 이면 잠금은 부른 쪽(chain.sh)이 쥐고 있다
if [ -z "${CHAIN:-}" ]; then
    if [ -e ~/BENCH_LOCK ]; then echo "[pi] BENCH_LOCK held: $(cat ~/BENCH_LOCK)"; exit 3; fi
    echo "samv71 fw_bench $MODE $NAME pid $$ $(date '+%F %T %Z')" > ~/BENCH_LOCK
fi
CAT=""
cleanup() { [ -n "$CAT" ] && kill "$CAT" 2>/dev/null; [ -z "${CHAIN:-}" ] && rm -f ~/BENCH_LOCK; sync; }
trap cleanup EXIT
log() { echo "[pi] $(date '+%F %T') $*" | tee -a "$L.runner"; }
health() { log "throttled=$(vcgencmd get_throttled | cut -d= -f2) temp=$(vcgencmd measure_temp | cut -d= -f2) $1"; }
OCD=(openocd -f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg)

stty -F /dev/ttyACM0 115200 cs8 -cstopb -parenb raw -echo -echoe -echok -ixon -crtscts
cat /dev/ttyACM0 >> "$L.serial" &
CAT=$!
sleep 0.3

# 파일 크기 off 이후에 pattern 이 나타날 때까지 기다린다(초)
wait_for() {
    local pat=$1 off=$2 lim=$3 t=0
    while [ "$t" -lt "$lim" ]; do
        if tail -c +"$((off + 1))" "$L.serial" 2>/dev/null | tr -d '\r' | grep -q -E "$pat"; then return 0; fi
        sleep 1; t=$((t + 1))
    done
    return 1
}
reset_board() {
    local off; off=$(stat -c %s "$L.serial")
    "${OCD[@]}" -c init -c "reset run" -c shutdown >> "$L.openocd" 2>&1 || { log "openocd reset failed"; return 1; }
    wait_for '^READY' "$off" 60 || { log "no READY after reset"; return 1; }
}
send() { printf '%s\n' "$1" > /dev/ttyACM0; }

run_one() {   # $1 = 명령, $2 = 시간제한
    reset_board || return 1
    local off; off=$(stat -c %s "$L.serial")
    log "send '$1'"
    send "$1"
    if wait_for '^(END|SWEEP_DONE|ERR|SWEEP unsupported)' "$off" "$2"; then
        wait_for '^READY' "$off" 30 || true
        log "done '$1'"
    else
        log "TIMEOUT '$1' after $2 s"
        return 1
    fi
}

health "start $MODE"
case "$MODE" in
    one) run_one "$4" "$3" ;;
    campaign)
        for r in $(seq "$3" "$4"); do
            health "before run $r"
            run_one "${CMD:-RUN} $r" "$5" || log "run $r failed"
            sync
        done ;;
    *) echo "unknown mode"; exit 2 ;;
esac
health "end $MODE"
