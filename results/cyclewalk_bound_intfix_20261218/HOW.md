# 만든 방법 (2026-12-18)

논문 V-B1 의 cycle-walking 숫자(33년, WCET 49.7 µs·490.7 µs, 두 번을 넘은 비율 9.67×10⁻⁷ 대 모형 9.54×10⁻⁷)를 2026-12-10 펌웨어와
120 B Space Packet 기준으로 다시 만든 것이다. 같은 폴더의 옛 판 `../cyclewalk_bound/`(2026-11-23)는 162 B 와 11-10 보드 캠페인을 썼다.

    # 저장소 최상위 폴더에서
    OUT=results/cyclewalk_bound_intfix_20261218 PKT_BYTES=120 \
      BOARD_SUMMARY=results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv \
      python3 results/cyclewalk_bound/compute_cyclewalk_bound.py

호출 수 분포(2절)는 순열의 성질이라 코드 판과 무관하다(12-11 에 2026-12-10 펌웨어로 돈 2^27 전수도 같은 분포였다:
`results_samv71/fw_bench/intfix_20261210/summary.md`).
