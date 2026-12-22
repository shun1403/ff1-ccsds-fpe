# 보드 코드 크기 — 반쪽 정수화 + 별칭·Q 고침 (2026-12-10)

`bench/samv71/size_probe/build_probe.sh` 기본 설정(-O2·-Os × 키 128·256 × sw·hw × 모든 구성, 108 줄) 그대로, `OUT` 만 이 폴더.
소스는 `bench/ff1c` 의 2026-12-10 판(`ff1_fast.inc` 만 12-07 판과 다름; 보드 펌웨어 src `bf634551153db8ad` 와 같은 소스).

- 옛 판과의 대조: `compare_old.md` (`compare_old.py`; 옛 = `code_size_cmac_20261205` + `code_size_dbit64_20261206`). 바뀐 줄은 B·D·D32·Dbit·Dbit64 뿐이고, 나머지 72 줄(A·C·Y·CTR·GCM·CMAC·AES·NONE)은 바이트 단위로 같다.
- -O2, AES-128 주변장치(`text_minus_none`, B): B 2,184 → 1,916, D 2,176 → 2,128, D32 2,200 → 2,032, Dbit 644 → 640, Dbit64 692 → 688.
- -O2, 소프트웨어 AES-128: B 3,096 → 2,884, D 3,044 → 3,020, D32 3,060 → 2,868, Dbit 1,560 (같음), Dbit64 1,608 → 1,600.
- -Os 는 −36 … +16 B (Dbit sw256 +16 B 는 정렬 채움).
- 스택은 캠페인 RES 줄의 `stack=` (칠하기, 실행 중 최대)으로 본다. 정적 추정은 `build/su_*/*.su`.
