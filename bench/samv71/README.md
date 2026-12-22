# bench/samv71 — SAM V71 Xplained Ultra (ATSAMV71Q21B, Cortex-M7 r1p1) 실측

보드는 Pi 3B 의 USB 에 꽂아 둔다(밤샘 측정 중 연구 PC 의 절전·재부팅과 무관하게 하려는 것). 빌드는 WSL, 기록·시리얼 수집은 Pi.

| 경로 | 내용 |
|---|---|
| `fw_test/` (이 저장소에는 없음) | 처음 만든 시험 펌웨어: 300 MHz 시계, I/D 캐시, USART1 → EDBG 가상 COM, OLED 화면 C, LED, 32.768 kHz 크리스털 기준 CPU 클록 측정. FF1 측정 펌웨어가 아니며, 보드 코드는 `common/` 으로 옮겼다 |
| `fw_bench/` | FF1 측정 펌웨어. 시리얼 명령 `RUN r` / `QUICK r` / `SWEEP <cfg> <sw\|hw> <0\|8>`. 매 실행 게이트(AES FIPS-197, FF1 NIST 예제 #1–#3, radix 2 벡터, CTR·GCM 을 x86 참조와 대조) → 50 구성(7 FF1 × AES 2 × 트윅 2 + 캐시 비움 14 + CTR·GCM 8)을 실행 번호로 섞은 순서로 측정 → `RES` 줄. 화면 A(진행)·B(결과). `build.sh` (`OPT=-O2`/`-Os`) |
| `common/` | 보드 공용 코드(`board.c`: 시계·시리얼·DWT·RTT·LED, `oled.c`: fw_test 판에 두 배 글씨·가운데 정렬을 더함) |
| `size_probe/` | 코드 크기 측정: 구성 하나만 링크한 펌웨어 − 빈 펌웨어 (`build_probe.sh` → `results_samv71/code_size/`) |
| `tools/pi_runner.sh`, `tools/chain.sh` | Pi 에서 실행: 보드 리셋 → READY 대기 → 명령 → 결과 수집. `chain.sh` 는 -O2 30회 → -Os 30회 → 2^27 전수를 무인으로 잇는다(잠금 `~/BENCH_LOCK` 을 전체 동안 쥠) |
| `tools/pi_bench.sh` | WSL 에서: `flash <elf>`, `one <이름> <초> "<명령>"`, `campaign …`(Pi 에서 분리 실행), `fetch <이름>` |
| `tools/aggregate_fw_bench.py` | `RES` 줄 → `raw_runs.csv`, `summary.csv`, `summary.md` (µs 는 그 부팅의 32.768 kHz 기준 클록 실측으로 변환) |
| `tools/pi_flash_capture.sh` | ELF 를 Pi 로 보내 OpenOCD 로 기록·검증·리셋, `/dev/ttyACM0` 수집, 로그를 `results_samv71/<이름>/` 로 가져옴. Pi 의 `~/BENCH_LOCK` 으로 다른 측정과 겹치지 않게 함 |
| `tools/render_oled_preview.py` | 같은 글꼴 표로 OLED 화면을 PNG 로 그림(글꼴 확인·미리보기) |
| `vendor/dfp_4.13.257/` | Microchip SAMV71 DFP 4.13.257 에서 꺼낸 헤더·GCC 시작 코드·링커 스크립트(Apache-2.0). 원본 `Microchip.SAMV71_DFP.4.13.257.atpack` sha256 `290ea7150ed87dbd4c4ff5b6780ebc2326c3e6dadc5bc0df737cdb540c09b0b3`, packs.download.microchip.com |
| `vendor/cmsis_5.9.0/` | ARM CMSIS_5 5.9.0 Core 헤더(core_cm7.h V5.1.6 등, Apache-2.0), github.com/ARM-software/CMSIS_5 |

## 도구

- WSL: Arm GNU Toolchain 14.2.Rel1 (`~/opt/arm-gnu-toolchain-14.2.rel1-x86_64-arm-none-eabi/`, gcc 14.2.1 20241119, 내려받은 tar.xz 는 Arm 공개 sha256 과 일치)
- Pi: openocd 0.12.0+rpt20250909 (apt), `-f interface/cmsis-dap.cfg -c "transport select swd" -f board/atmel_samv71_xplained_ultra.cfg`

## 빌드와 실행

```bash
bench/samv71/fw_bench/build.sh                                  # OPT=-Os 로 바꿀 수 있음
bench/samv71/tools/pi_flash_capture.sh bench/samv71/fw_bench/build/fw_bench_O2.elf 15
```

## 주의

- DFP 의 `samv71q21b_flash.ld` 는 RAM 기본값이 `0x00000000`, 128 KB 다. 이 보드의 GPNVM 7–8 = 0(TCM 없음)에서는 SRAM 이 `0x20400000`, 384 KB 라서 빌드 때 `--defsym` 으로 덮어쓴다(공장 펌웨어의 초기 스택 `0x20400850` 도 이 영역).
- DFP 의 `system_samv71q21b.c` 는 시계를 건드리지 않고 `SystemCoreClock = 4 MHz` 로 적지만, 이 칩의 리셋 직후 주 RC 는 12 MHz 다(CKGR_MOR.MOSCRCF = 2 실측). 시작 코드는 FPU·캐시·워치독을 다루지 않으므로 `_on_reset()` 과 `main()` 에서 한다.
- 공장 펌웨어 백업: 2 MB 를 두 번 읽어 sha256 일치, 쓰인 부분은 앞쪽 약 2.2 KB. 백업 파일은 이 저장소에 넣지 않았다.
