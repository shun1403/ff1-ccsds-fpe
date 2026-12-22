"""코드 크기 새(2026-12-10, 반쪽 정수화 + 별칭·Q 고침) 대 옛 판 비교.
옛: code_size_cmac_20261205 (Dbit64 밖 모든 구성), code_size_dbit64_20261206 (Dbit64). 열 text_minus_none (= 구성 하나 − CFG_NONE, .rodata 포함).
사용: python3 compare_old.py > compare_old.md"""
import csv, os
H = os.path.dirname(os.path.abspath(__file__))
def load(p):
    return {(r["opt"], r["key"], r["aes"], r["cfg"]): int(r["text_minus_none"]) for r in csv.DictReader(open(p))}
new = load(os.path.join(H, "code_size.csv"))
old = load(os.path.join(H, "..", "code_size_cmac_20261205", "code_size.csv"))
old.update(load(os.path.join(H, "..", "code_size_dbit64_20261206", "code_size.csv")))
print("# 보드 코드 크기: 새 (12-10 소스: 반쪽 정수화 + 별칭·Q 고침) 대 옛 (12-05 cmac, 12-06 dbit64)\n")
print("값은 `text_minus_none` (B). 바뀐 줄만 적는다.\n")
print("| opt | key | aes | cfg | 옛 | 새 | 차 |\n|---|---|---|---|---|---|---|")
same = 0
for k in sorted(new):
    if k in old and old[k] != new[k]:
        print(f"| {' | '.join(k)} | {old[k]:,} | {new[k]:,} | {new[k]-old[k]:+,} |")
    elif k in old:
        same += 1
missing = [k for k in new if k not in old]
print(f"\n같은 줄 {same}, 옛 판에 없는 줄 {len(missing)}: {missing}")
