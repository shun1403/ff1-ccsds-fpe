# 보드 코드 크기 — Dbit64 (2026-12-06)

- 명령: `OPTS="O2 Os" KBS=128 PROBE_CFGS="NONE AES Dbit Dbit64 D Y" OUT=$PWD/results_samv71/code_size_dbit64_20261206 bench/samv71/size_probe/build_probe.sh`
- 방법은 `code_size_v2` 와 같다: 구성 하나만 링크한 펌웨어의 `.text` − CFG_NONE. 보드에 올리지 않는다.
- Dbit64 프로브는 n = 57, 트윅 4 B (카운터 은닉 설계, 에포크 트윅). 크기는 n 에 무관하다(n 은 세션 값).

| opt | AES | Dbit (27비트, 기존 함수) | Dbit64 (n ≤ 64) | 차이 |
|---|---|---|---|---|
| -O2 | 주변장치(hw) | 644 B | 692 B | +48 B |
| -O2 | 소프트웨어(sw, AES 포함) | 1,560 B | 1,608 B | +48 B |
| -Os | hw | 696 B | 736 B | +40 B |
| -Os | sw | 1,388 B | 1,420 B | +32 B |

비교: D (uint64) -O2 hw 2,176 B, Y (GMP) -O2 hw 78,568 B.

## code_size_v2 와의 대조

- -O2 의 기존 행(NONE·AES·Dbit·D·Y, sw·hw)은 `code_size_v2` 와 바이트까지 같다.
- -Os sw 의 Dbit (1,368 → 1,388 B) 와 D (2,816 → 2,824 B) 만 다르다.
  - 원인 (nm 으로 확인): `ff1_fast.inc` 에 Dbit64 가 늘어 같은 번역 단위의 `ff1c_q_len` 호출 지점이 많아지자 -Os 에서 GCC 가 이 static inline 도우미를 인라인하지 않고 따로 두었다(16 B). 그래서 `ff1_Dbit_init_sw` 148 → 152 B, `ff1_D_init_sw` 336 → 328 B.
  - 바뀐 것은 세션 초기화 함수뿐이고, 패킷 경로의 암호화 함수 크기는 같다. -Os hw 행은 같다.
  - 이전 캠페인의 -Os 수치는 그때 빌드(보관된 ELF)의 값이므로 영향이 없다. 앞으로 -Os 로 다시 재면 이 20 B·8 B 차이가 생긴다.
