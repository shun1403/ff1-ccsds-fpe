# 만든 방법 (2026-12-18)

논문 IV-E 운용 지침의 표 크기와 초기화 시간(N = 1,000 에서 8,000 B, 둘을 합쳐 보드 SRAM 의 4 %, 비트 묶음 경로 AES 주변장치로
약 10.1 ms)을 반쪽 정수화 뒤 재측정 값으로 다시 만든 것이다. 옛 판 `../table_lookup/`(2026-11-23)은 11-10·11-19 캠페인을 썼다.

    # 저장소 최상위 폴더에서
    OUT=results/table_lookup_intfix_20261218 \
      X86_SUMMARY=results/ff1c_x86_intfix2_20261210/main/summary.csv \
      PI_SUMMARY=results/ff1c_pi_intfix2_20261212/main/summary.csv \
      BOARD_SUMMARY=results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv \
      python3 results/table_lookup/compute_table_lookup.py

초기화 시간 표는 cycle-walking 기대 호출 수(2048/2046)를 곱한 값이고, 논문은 호출당 시간 × N 으로 적었다(둘 다 10.1 ms).
