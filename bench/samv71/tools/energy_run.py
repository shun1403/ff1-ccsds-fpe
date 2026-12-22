#!/usr/bin/env python3
"""Pi 에서 실행: 패킷당 에너지 측정.

보드(fw_bench 의 LOOP 명령)에 측정점을 하나씩 돌리면서, MCU CURRENT MEASURE 헤더에 직렬로 넣은
멀티미터(Keysight 34460A, USBTMC)로 MCU 전류를 읽는다. 표준 라이브러리만 쓴다.

  python3 energy_run.py <이름> [--reps 3] [--secs 20] [--range 1] [--nplc 10] [--points A:sw,D:hw,...] [--func curr|volt]
  전압(--func volt --range 10): 점퍼를 다시 끼우고, 빨간 리드를 HI 로 옮기고, 탐침을 3V3·GND 구멍에 꽂은 뒤 실행한다.

결과 (~/samv71/logs/):
  <이름>.serial   보드 출력 전체
  <이름>.csv      멀티미터 읽기마다 한 행: rep,order,cfg,aes,t_s,amps
  <이름>.loops    LOOP_DONE 줄마다 한 행(rep,order 와 같이)
  <이름>.log      진행 기록, 멀티미터 설정, Pi 상태
t_s 는 Pi 가 LOOP_BEGIN 을 받은 때부터의 초다. 집계에서는 앞 3 초와 끝 0.3 초를 버린다.
"""
import argparse
import os
import random
import re
import subprocess
import sys
import termios
import threading
import time

LOG = os.path.expanduser("~/samv71/logs")
LOCK = os.path.expanduser("~/BENCH_LOCK")
SER = "/dev/ttyACM0"
OCD = ["openocd", "-f", "interface/cmsis-dap.cfg", "-c", "transport select swd",
       "-f", "board/atmel_samv71_xplained_ultra.cfg"]
POINTS = ["A:sw", "A:hw", "Y:sw", "Y:hw", "D:sw", "D:hw", "D32:sw", "D32:hw", "Dbit:sw", "Dbit:hw",
          "gcm:hwgcm", "gcm:sw", "ctr:sw", "ctr:hw", "idle:spin", "idle:wfi"]


class Serial:
    """보드 가상 COM. 받은 줄을 (시각, 줄) 로 쌓고 파일에도 쓴다."""

    def __init__(self, path, logpath):
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY)
        a = termios.tcgetattr(self.fd)
        a[0] = 0; a[1] = 0; a[3] = 0
        a[2] = termios.CS8 | termios.CREAD | termios.CLOCAL
        a[4] = a[5] = termios.B115200
        a[6][termios.VMIN] = 1; a[6][termios.VTIME] = 0
        termios.tcsetattr(self.fd, termios.TCSANOW, a)
        termios.tcflush(self.fd, termios.TCIOFLUSH)
        self.lines = []
        self.cv = threading.Condition()
        self.out = open(logpath, "a", buffering=1)
        self.stop = False
        threading.Thread(target=self._rx, daemon=True).start()

    def _rx(self):
        buf = b""
        while not self.stop:
            try:
                b = os.read(self.fd, 4096)
            except OSError:
                time.sleep(0.05)
                continue
            buf += b
            while b"\n" in buf:
                ln, buf = buf.split(b"\n", 1)
                s = ln.decode("ascii", "replace").rstrip("\r")
                self.out.write(s + "\n")
                with self.cv:
                    self.lines.append((time.monotonic(), s))
                    self.cv.notify_all()

    def send(self, s):
        os.write(self.fd, (s + "\n").encode())

    def wait(self, pat, start, timeout):
        """start 번째 줄부터 pat 과 맞는 줄을 기다린다 → (번호, 시각, 줄) 또는 None"""
        rx = re.compile(pat)
        end = time.monotonic() + timeout
        with self.cv:
            i = start
            while True:
                while i < len(self.lines):
                    t, s = self.lines[i]
                    if rx.search(s):
                        return i, t, s
                    i += 1
                left = end - time.monotonic()
                if left <= 0:
                    return None
                self.cv.wait(left)

    def mark(self):
        with self.cv:
            return len(self.lines)


class Meter:
    """Keysight 34460A, Linux usbtmc 드라이버(/dev/usbtmc*)로 SCPI."""

    def __init__(self, path):
        self.fd = os.open(path, os.O_RDWR)

    def w(self, cmd):
        os.write(self.fd, (cmd + "\n").encode())

    def q(self, cmd):
        """응답이 여러 조각으로 올 수 있어 줄바꿈까지 읽는다(덜 읽으면 다음 질의가 -410 이 된다)"""
        self.w(cmd)
        buf = b""
        while not buf.endswith(b"\n"):
            b = os.read(self.fd, 4096)
            if not b:
                break
            buf += b
        return buf.decode("ascii", "replace").strip()


def log(f, msg):
    s = time.strftime("%F %T ") + msg
    print(s, flush=True)
    f.write(s + "\n")
    f.flush()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--secs", type=int, default=20)
    ap.add_argument("--range", default="1", help="전류 범위(A), 고정")
    ap.add_argument("--nplc", default="10")
    ap.add_argument("--func", choices=["curr", "volt"], default="curr",
                    help="volt: 점퍼를 다시 끼우고 빨간 리드를 HI 로 옮긴 뒤 3V3–GND 전압을 잴 때")
    ap.add_argument("--points", default=",".join(POINTS))
    a = ap.parse_args()
    points = [tuple(p.split(":")) for p in a.points.split(",")]
    base = os.path.join(LOG, a.name)
    for ext in (".csv", ".loops", ".serial"):
        if os.path.exists(base + ext):
            sys.exit("이미 있음: %s%s (다른 이름을 줄 것)" % (base, ext))
    if os.path.exists(LOCK):
        sys.exit("BENCH_LOCK 이 있음: " + open(LOCK).read().strip())
    with open(LOCK, "w") as f:
        f.write("energy_run %s pid %d\n" % (a.name, os.getpid()))
    lf = open(base + ".log", "a")
    try:
        devs = sorted(d for d in os.listdir("/dev") if d.startswith("usbtmc"))
        if not devs:
            sys.exit("멀티미터(/dev/usbtmc*) 가 없음: USB 케이블과 전원을 확인")
        dev = "/dev/" + devs[0]
        if not os.access(dev, os.R_OK | os.W_OK):
            subprocess.run(["sudo", "-n", "chmod", "666", dev], check=True)
        m = Meter(dev)
        log(lf, "meter %s %s" % (dev, m.q("*IDN?")))
        m.w("*CLS")
        F = "CURR" if a.func == "curr" else "VOLT"
        m.w("CONF:%s:DC %s" % (F, a.range))
        m.w("%s:DC:NPLC %s" % (F, a.nplc))
        m.w("TRIG:SOUR IMM")
        m.w("TRIG:COUN 1")
        m.w("SAMP:COUN 1")
        log(lf, "meter func=%s range=%s nplc=%s autozero=%s err=%s" % (m.q("FUNC?"), m.q(F + ":DC:RANG?"), m.q(F + ":DC:NPLC?"),
                                                                         m.q(F + ":DC:ZERO:AUTO?"), m.q("SYST:ERR?")))
        for c in (["vcgencmd", "get_throttled"], ["vcgencmd", "measure_temp"]):
            log(lf, "pi " + subprocess.run(c, capture_output=True, text=True).stdout.strip())

        s = Serial(SER, base + ".serial")
        st = s.mark()
        r = subprocess.run(OCD + ["-c", "init", "-c", "reset run", "-c", "shutdown"], capture_output=True, text=True)
        open(base + ".openocd", "a").write(r.stdout + r.stderr)
        if not s.wait(r"^READY", st, 60):
            sys.exit("리셋 뒤 READY 가 없음")
        src = [ln for _, ln in s.lines if ln.startswith("ENV fw=")]
        log(lf, "board " + (src[-1] if src else "ENV 없음"))

        csv = open(base + ".csv", "w", buffering=1)
        csv.write("rep,order,cfg,aes,t_s,%s\n" % ("amps" if a.func == "curr" else "volts"))
        loops = open(base + ".loops", "w", buffering=1)
        for rep in range(1, a.reps + 1):
            order = points[:]
            random.Random(rep).shuffle(order)
            for k, (cfg, aes) in enumerate(order):
                st = s.mark()
                s.send("LOOP %s %s %d" % (cfg, aes, a.secs))
                b = s.wait(r"^(LOOP_BEGIN|ERR)", st, 15)
                if not b or b[2].startswith("ERR"):
                    log(lf, "rep %d %s %s: 시작 실패 %s" % (rep, cfg, aes, b[2] if b else "시간 초과"))
                    continue
                t0 = b[1]
                n = 0
                while True:
                    v = m.q("READ?")
                    t = time.monotonic() - t0
                    csv.write("%d,%d,%s,%s,%.3f,%s\n" % (rep, k, cfg, aes, t, v))
                    n += 1
                    if s.wait(r"^LOOP_DONE", b[0], 0) or t > a.secs + 30:
                        break
                d = s.wait(r"^LOOP_DONE", b[0], 30)
                s.wait(r"^READY", b[0], 10)
                loops.write("rep=%d order=%d %s\n" % (rep, k, d[2] if d else "LOOP_DONE 없음"))
                log(lf, "rep %d %2d/%d %s %s: 읽기 %d, %s" % (rep, k + 1, len(order), cfg, aes, n,
                                                          re.sub(r".*(us_per_call=\S+ chk=\S+).*", r"\1", d[2]) if d else "?"))
        log(lf, "meter err=%s" % m.q("SYST:ERR?"))
        for c in (["vcgencmd", "get_throttled"], ["vcgencmd", "measure_temp"]):
            log(lf, "pi " + subprocess.run(c, capture_output=True, text=True).stdout.strip())
        log(lf, "end")
        s.stop = True
    finally:
        try:
            os.remove(LOCK)
        except OSError:
            pass


if __name__ == "__main__":
    main()
