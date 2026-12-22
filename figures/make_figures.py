"""논문의 그림 2(board)와 그림 3(sweep)을 그린다 (한국어·영어 이름표).

측정을 다시 하지 않는다. 저장소의 results/ 와 results_samv71/ 에 있는 캠페인 CSV 를 읽어 그린다.
  그림 board : 보드(SAM V71)의 패킷당 시간과 코드 크기 (5.3절)
      results_samv71/fw_bench/campaign_20261110/summary.csv  (-O2, 트윅 8, warm)
      results_samv71/code_size_v2/code_size.csv               (O2, AES-128, text_minus_none)
  그림 sweep : radix·n 스윕의 Yang/uint64 시간비, x86 과 Pi 3B (5.4절, R2-C1c)
      results/ff1c_x86_sweep/summary.csv, results/ff1c_pi_sweep/summary.csv (part=sweep, -O2, 트윅 8, AES-128)

인쇄 크기 그대로 그린다 (IEEE 한 단 폭 3.5 in, 글자 8 pt). 그림 안에 제목은 넣지 않는다 (R2-Q3f).
출력: out/fig_<이름>_<ko|en>.png (600 dpi) 와 .pdf

실행: python3 make_figures.py            (이전 코드의 2026-11 측정 판: 위 입력 → out/)
      python3 make_figures.py intfix     (논문 판: 새 코드로 다시 잰 값, 2026-12-13 → out_intfix/)
        보드: results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv, results_samv71/code_size_intfix_20261210/code_size.csv
        스윕: results/ff1c_x86_intfix2_20261210/sweep/summary.csv, results/ff1c_pi_intfix2_20261212/sweep/summary.csv,
              results_samv71/fw_bench/grid_20261215/summary.csv (보드 GRID, 2026-12-15; intfix 판의 스윕 그림은 2×2 —
              (a) x86, (b) Pi 3B, (c) 보드 AES 주변장치, (d) 보드 소프트웨어 AES; 보드의 기준점 n = 41·57 은 격자에 없어 뺀다)

영문 글꼴은 논문 본문·표·그림 1 과 같은 Times 계열(Times New Roman)이다. 설명은 캡션 대신 그림 안에 둔다 —
  그림 board: 가로축 이름에 '.text 증가분', 범례에 '같은 구성' 선(한 열),
  소프트웨어 AES 의 uint64·uint32 빈 원에 직접 이름표, 'NIST FF1 + P-block 생략' 메모
  (그 구성은 코드 크기가 NIST FF1 과 같아 점을 그리지 않고, 시간은 표 7 에 있다).
  그림 sweep(intfix): 위 줄(x86, Pi)과 아래 줄(보드)의 세로축 범위를 따로 두되 눈금 간격(단위당 길이)은 같게 해
  빈 공간을 줄였다; 범례와 '1 위' 메모는 (d) 의 빈 위쪽으로.
  FIG_OUT=<폴더> 로 출력 폴더를, FIG_LANGS=en 으로 언어를 고를 수 있다(기존 출력을 덮어쓰지 않으려고).
"""
import sys
import csv
import re
import math
import os

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib import font_manager, rcParams
from matplotlib.lines import Line2D
from matplotlib.ticker import FixedLocator, FuncFormatter, NullFormatter, NullLocator
import matplotlib.patheffects as pe

HALO = [pe.withStroke(linewidth=2.2, foreground="white")]

NS3 = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))   # 저장소 최상위
HERE = os.path.dirname(os.path.abspath(__file__))
INTFIX = len(sys.argv) > 1 and sys.argv[1] == "intfix"
OUT = os.environ.get("FIG_OUT") or os.path.join(HERE, "out_intfix" if INTFIX else "out")
LANGS = tuple(os.environ.get("FIG_LANGS", "ko,en").split(","))
SRC = {
    "board": "results_samv71/fw_bench/intfix_20261210/run_O2/summary.csv" if INTFIX else "results_samv71/fw_bench/campaign_20261110/summary.csv",
    "size": "results_samv71/code_size_intfix_20261210/code_size.csv" if INTFIX else "results_samv71/code_size_v2/code_size.csv",
    "x86": "results/ff1c_x86_intfix2_20261210/sweep/summary.csv" if INTFIX else "results/ff1c_x86_sweep/summary.csv",
    "pi": "results/ff1c_pi_intfix2_20261212/sweep/summary.csv" if INTFIX else "results/ff1c_pi_sweep/summary.csv",
    "grid": "results_samv71/fw_bench/grid_20261215/summary.csv" if INTFIX else None,
}

FONTS = {"ko": os.environ.get("FIG_FONT_KO", "/mnt/c/Windows/Fonts/malgun.ttf"),
         "en": os.environ.get("FIG_FONT_EN", "/mnt/c/Windows/Fonts/times.ttf")}   # 다른 OS 에서는 환경 변수로 글꼴 파일을 준다

# 팔레트: 파랑·주황 두 색 + 잉크(글자·축·격자 회색)
BLUE, ORANGE = "#2a78d6", "#eb6834"
INK, INK2, MUTED, GRID = "#0b0b0b", "#52514e", "#898781", "#e1e0d9"
FS = 8  # pt, 인쇄 크기 기준

L = {
    "ko": {
        "A": "NIST FF1 (GMP)", "Y": "Yang et al. (GMP)",
        "D": "uint64 경로", "D32": "uint32 경로", "Dbit": "비트 묶음 경로",
        "gmp": "GMP 기반", "fixed": "고정폭 경로",
        "hw": "AES 주변장치", "sw": "소프트웨어 AES",
        "bx": "FF1 + AES 드라이버 코드 (.text 증가분, KB, 로그 눈금)", "by": "패킷당 암호화 시간 (µs, 로그 눈금)",
        "line": "같은 구성", "omit": "NIST FF1 + P-블록은 생략\n(코드 크기 같음, 시간은 [표 7])", "D_sw": "uint64", "D32_sw": "uint32",
        "sx": "도메인 크기 n·log$_2$ radix (비트)", "sy": "시간비 (Yang et al. / uint64 경로)",
        "x86": "(a) x86 (Core i7-12700F)", "pi": "(b) Pi 3B (Cortex-A53)",
        "bhw": "(c) SAM V71 (Cortex-M7)\nAES 주변장치", "bsw": "(d) SAM V71 (Cortex-M7)\n소프트웨어 AES",
        "below": "1 아래:\nYang et al.이 더 빠름", "above": "1 위:\nuint64 경로가 더 빠름",
        "r2": "기수 2", "rest": "다른 기수 9개", "proj": "n = 27 (본 논문)",
    },
    "en": {
        "A": "NIST FF1 (GMP)", "Y": "Yang et al. (GMP)",
        "D": "uint64 path", "D32": "uint32 path", "Dbit": "Bit-packed path",
        "gmp": "GMP-based", "fixed": "Fixed-width paths",
        "hw": "AES peripheral", "sw": "Software AES",
        "bx": "FF1 + AES driver code (.text increment, KB, log scale)", "by": "Encryption time per packet (µs, log scale)",
        "line": "same configuration", "omit": "NIST FF1 + P-block omitted\n(same code size; times in Table 7)", "D_sw": "uint64", "D32_sw": "uint32",
        "sx": "Domain size n·log$_2$ radix (bits)", "sy": "Time ratio (Yang et al. / uint64 path)",
        "x86": "(a) x86 (Core i7-12700F)", "pi": "(b) Pi 3B (Cortex-A53)",
        "bhw": "(c) SAM V71 (Cortex-M7)\nAES peripheral", "bsw": "(d) SAM V71 (Cortex-M7)\nsoftware AES",
        "below": "Below 1:\nYang et al. faster", "above": "Above 1:\nuint64 path faster",
        "r2": "radix 2", "rest": "other 9 radices", "proj": "n = 27 (this work)",
    },
}


def setup(lang):
    font_manager.fontManager.addfont(FONTS[lang])
    rcParams.update({
        "font.family": font_manager.FontProperties(fname=FONTS[lang]).get_name(),
        "font.size": FS, "axes.labelsize": FS, "xtick.labelsize": FS, "ytick.labelsize": FS,
        "legend.fontsize": FS, "axes.unicode_minus": False,
        "axes.edgecolor": INK2, "axes.linewidth": 0.6, "axes.labelcolor": INK,
        "xtick.color": INK2, "ytick.color": INK2, "xtick.labelcolor": INK, "ytick.labelcolor": INK,
        "xtick.major.width": 0.6, "ytick.major.width": 0.6, "xtick.minor.width": 0.4, "ytick.minor.width": 0.4,
        "xtick.major.size": 3, "ytick.major.size": 3, "xtick.minor.size": 1.8, "ytick.minor.size": 1.8,
        "pdf.fonttype": 42, "savefig.dpi": 600, "mathtext.default": "regular",
        "savefig.facecolor": "white",
    })


def style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.grid(True, which="major", color=GRID, lw=0.5, ls="-")
    ax.set_axisbelow(True)


def save(fig, name, lang):
    os.makedirs(OUT, exist_ok=True)
    for ext in ("png", "pdf"):
        fig.savefig(os.path.join(OUT, "fig_%s_%s.%s" % (name, lang, ext)), bbox_inches="tight", pad_inches=0.02)
    plt.close(fig)


# ------------------------------------------------------------------ 데이터
def board_data():
    t = {}
    with open(os.path.join(NS3, SRC["board"])) as f:
        for r in csv.DictReader(f):
            if r["opt"] == "-O2" and r["tw"] == "8" and r["cache"] == "warm":
                t[(r["cfg"], r["aes"])] = float(r["mean_us"])
    sz = {}
    with open(os.path.join(NS3, SRC["size"])) as f:
        for r in csv.DictReader(f):
            if r["opt"] == "O2" and r["key"] == "128":
                sz[(r["cfg"], r["aes"])] = int(r["text_minus_none"]) / 1000.0
    return t, sz


def sweep_data(path):
    t = {}
    with open(os.path.join(NS3, path)) as f:
        for r in csv.DictReader(f):
            if r["part"] == "sweep" and r["opt"] == "O2" and r["tw"] == "8" and r["keybits"] == "128":
                t[(r["mode"], int(r["radix"]), int(r["n"]))] = float(r["mean_us"])
    by_radix = {}
    for (m, rad, n), v in t.items():
        if m == "D":
            by_radix.setdefault(rad, []).append((n * math.log2(rad), t[("Y", rad, n)] / v, n))
    for rad in by_radix:
        by_radix[rad].sort()
    return by_radix


def grid_data(path, aes, keep):
    """보드 GRID summary.csv → sweep_data 와 같은 모양. keep: x86 격자의 (radix, n) 만 남긴다 (기준점 n = 41·57 빼기)."""
    t = {}
    with open(os.path.join(NS3, path)) as f:
        for r in csv.DictReader(f):
            if r["opt"] == "-O2" and r["tw"] == "8" and r["cache"] == "warm" and r["aes"] == aes:
                m = re.fullmatch(r"(\w+?)_r(\d+)n(\d+)", r["cfg"])
                t[(m.group(1), int(m.group(2)), int(m.group(3)))] = float(r["mean_us"])
    by_radix = {}
    for (m, rad, n), v in t.items():
        if m == "D" and (rad, n) in keep:
            by_radix.setdefault(rad, []).append((n * math.log2(rad), t[("Y", rad, n)] / v, n))
    for rad in by_radix:
        by_radix[rad].sort()
    return by_radix


# ------------------------------------------------------------------ 그림 board
CFGS = [("A", "gmp"), ("Y", "gmp"), ("D", "fixed"), ("D32", "fixed"), ("Dbit", "fixed")]
GROUP = {"gmp": (ORANGE, "s"), "fixed": (BLUE, "o")}
# 이름표 위치 (AES 주변장치 점 기준, 포인트 단위 오프셋, 정렬)
# GMP 두 구성은 코드 크기가 거의 같아 점이 한 세로줄에 모이므로, 이름표를 점이 아니라 두 점을 잇는 선의 가운데 왼쪽에 둔다.
LABEL_AT = {"A": ("mid", -6, 0, "right", "center"), "Y": ("mid", -6, 0, "right", "center"),
            "D": ("hw", 6, 0, "left", "center"), "D32": ("hw", 6, 0, "left", "center"),
            "Dbit": ("hw", 6, -1, "left", "center")}


def fig_board(lang):
    t, sz = board_data()
    lab = L[lang]
    fig, ax = plt.subplots(figsize=(3.5, 2.75))
    style(ax)
    for cfg, grp in CFGS:
        c, mk = GROUP[grp]
        xh, yh = sz[(cfg, "hw")], t[(cfg, "hw")]
        xs, ys = sz[(cfg, "sw")], t[(cfg, "sw")]
        ax.plot([xh, xs], [yh, ys], color=c, lw=0.8, alpha=0.55, zorder=2)
        ax.plot(xs, ys, marker=mk, ms=5.5, mfc="white", mec=c, mew=1.2, ls="none", zorder=3)
        ax.plot(xh, yh, marker=mk, ms=5.5, mfc=c, mec="white", mew=0.6, ls="none", zorder=4)
        at, dx, dy, ha, va = LABEL_AT[cfg]
        xy = (xh, yh) if at == "hw" else (math.sqrt(xh * xs), math.sqrt(yh * ys))
        ax.annotate(lab[cfg], xy, xytext=(dx, dy), textcoords="offset points", ha=ha, va=va,
                    color=INK, fontsize=FS, path_effects=HALO, zorder=5)
        if cfg in ("D", "D32"):   # 소프트웨어 AES 의 두 빈 원은 붙어 있어 직접 이름표 (위: uint64, 아래: uint32)
            ax.annotate(lab[cfg + "_sw"], (xs, ys), xytext=(5, 3 if cfg == "D" else -3), textcoords="offset points",
                        ha="left", va="center", color=INK, fontsize=FS, path_effects=HALO, zorder=5)
    # 한글은 글이 넓어 메모를 'uint32 경로' 이름표 위로 올리고, 범례는 두 열로 둔다(영문판은 그대로)
    ax.text(0.98, 0.03 if lang == "en" else 0.18, lab["omit"], transform=ax.transAxes, ha="right", va="bottom",
            color=INK2, fontsize=FS, linespacing=1.15)
    ax.set_xscale("log")
    ax.set_yscale("log")
    ax.set_xlim(0.35, 200)
    ax.set_ylim(8, 800)
    ax.xaxis.set_major_locator(FixedLocator([0.5, 1, 2, 5, 10, 20, 50, 100]))
    ax.xaxis.set_major_formatter(FuncFormatter(lambda v, _: "%g" % v))
    ax.xaxis.set_minor_formatter(NullFormatter())
    ax.yaxis.set_major_locator(FixedLocator([10, 20, 50, 100, 200, 500]))
    ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: "%g" % v))
    ax.yaxis.set_minor_formatter(NullFormatter())
    ax.set_xlabel(lab["bx"])
    ax.set_ylabel(lab["by"])
    h = [Line2D([], [], marker="s", ms=5, mfc=ORANGE, mec="white", ls="none", label=lab["gmp"]),
         Line2D([], [], marker="o", ms=5, mfc=BLUE, mec="white", ls="none", label=lab["fixed"]),
         Line2D([], [], color=INK2, lw=0.8, alpha=0.55, label=lab["line"]),
         Line2D([], [], marker="o", ms=5, mfc=INK2, mec="white", ls="none", label=lab["hw"]),
         Line2D([], [], marker="o", ms=5, mfc="white", mec=INK2, mew=1.1, ls="none", label=lab["sw"])]
    ax.legend(handles=h, loc="upper left", ncol=1 if lang == "en" else 2, frameon=False, handletextpad=0.3,
              borderaxespad=0.2, labelspacing=0.3, handlelength=1.4, columnspacing=0.9)
    save(fig, "board", lang)
    return {(c, a): (sz[(c, a)], t[(c, a)]) for c, _ in CFGS for a in ("hw", "sw")}


# ------------------------------------------------------------------ 그림 sweep
CONTEXT = "#bdbbb3"   # 배경 기수 선 (회색)
YTOP, YBOT = (0.95, 1.40), (0.95, 2.0)   # intfix 2×2 의 위·아래 줄 세로축 범위


def fig_sweep(lang):
    """플랫폼별 패널. 기수 2(본 논문)만 선으로 강조하고, 나머지 9개 기수는 선 없는 회색 점. 설명은 범례 하나로((b), intfix 판은 (d)).
    2026-11 판: 1×2 (x86, Pi), 세로축은 두 패널이 같다. intfix 판: 2×2 (x86, Pi, 보드 AES 주변장치, 보드 소프트웨어 AES),
    세로축 범위는 위·아래 줄이 따로이고 눈금 간격(단위당 길이)은 같다."""
    lab = L[lang]
    used = {"x86": sweep_data(SRC["x86"]), "pi": sweep_data(SRC["pi"])}
    if INTFIX:
        keep = {(rad, p[2]) for rad, pts in used["x86"].items() for p in pts}
        used["bhw"] = grid_data(SRC["grid"], "hw", keep)
        used["bsw"] = grid_data(SRC["grid"], "sw", keep)
        # 위 줄(x86·Pi 1.09–1.32)과 아래 줄(보드 1.03–1.92)의 세로축 범위를 따로, 단위당 길이는 같게 (높이 비 = 범위 비)
        fig, axs = plt.subplots(2, 2, sharex=True, sharey="row", figsize=(3.5, 3.25),
                                gridspec_kw={"height_ratios": [YTOP[1] - YTOP[0], YBOT[1] - YBOT[0]]})
        fig.subplots_adjust(wspace=0.1, hspace=0.5)
        axes = list(axs.flat)
        keys = ["x86", "pi", "bhw", "bsw"]
    else:
        fig, axes = plt.subplots(1, 2, sharey=True, figsize=(3.5, 2.35))
        fig.subplots_adjust(wspace=0.1)
        keys = ["x86", "pi"]
    for i, (ax, key) in enumerate(zip(axes, keys)):
        style(ax)
        d = used[key]
        ax.axhline(1.0, color=INK2, lw=0.8, zorder=1)
        # 다른 기수 9개: 선 없이 옅은 회색 점만 (선 9개가 엉키지 않게, 보간도 하지 않음)
        rest = [p for rad, pts in d.items() if rad != 2 for p in pts]
        ax.plot([p[0] for p in rest], [p[1] for p in rest], ls="none", marker="o", ms=2.4,
                mfc=CONTEXT, mec="none", zorder=2)
        r2 = d[2]
        ax.plot([p[0] for p in r2], [p[1] for p in r2], color=BLUE, lw=1.3, marker="o", ms=3.0,
                mfc=BLUE, mec="white", mew=0.5, zorder=4)
        p27 = [p for p in r2 if p[2] == 27][0]
        ax.plot(*p27[:2], marker="o", ms=7.5, mfc="none", mec=INK, mew=0.8, zorder=5)
        ax.set_xlim(12, 120)
        ax.set_xticks([20, 60, 100])
        ax.set_title(lab[key], loc="left", fontsize=FS, color=INK, pad=3, linespacing=1.1)
        left = (i % 2 == 0)
        ax.tick_params(axis="y", which="both", left=left)
    a, b = axes[0], axes[1]
    if INTFIX:   # 새 코드 재측정 + 보드 GRID: 모든 점이 1 위(x86·Pi 1.09–1.32, 보드 1.03–1.92)
        a.set_ylim(*YTOP)
        a.set_yticks([1.0, 1.2, 1.4])
        axes[2].set_ylim(*YBOT)
        axes[2].set_yticks([1.0, 1.2, 1.4, 1.6, 1.8, 2.0])
        fig.supylabel(lab["sy"], fontsize=FS, x=-0.01)
        fig.supxlabel(lab["sx"], fontsize=FS, y=0.0)
    else:
        a.set_ylim(0.55, 1.38)
        a.set_yticks([0.6, 0.8, 1.0, 1.2])
        a.set_ylabel(lab["sy"])
        fig.supxlabel(lab["sx"], fontsize=FS, y=-0.04)
    if INTFIX:   # 빈 곳: (d) 의 위쪽 (보드 소프트웨어 AES 점은 1.21 이하) — 범례 아래에 '1 위' 메모
        axes[3].text(16, 1.50, lab["above"], ha="left", va="top", color=INK2, fontsize=FS, linespacing=1.15)
    else:
        b.text(16, 0.965, lab["below"], ha="left", va="top", color=INK2, fontsize=FS, linespacing=1.15)
    h = [Line2D([], [], color=BLUE, lw=1.3, marker="o", ms=3.0, mfc=BLUE, mec="white", mew=0.5, label=lab["r2"]),
         Line2D([], [], ls="none", marker="o", ms=2.4, mfc=CONTEXT, mec="none", label=lab["rest"]),
         Line2D([], [], ls="none", marker="o", ms=7.5, mfc="none", mec=INK, mew=0.8, label=lab["proj"])]
    if INTFIX:
        axes[3].legend(handles=h, loc="upper left", bbox_to_anchor=(0.02, 1.0), frameon=False, handlelength=1.6,
                 handletextpad=0.5, borderaxespad=0.2, labelspacing=0.45)
    else:
        b.legend(handles=h, loc="lower left", bbox_to_anchor=(0.02, 0.02), frameon=False, handlelength=1.6,
                 handletextpad=0.5, borderaxespad=0.2, labelspacing=0.45)
    save(fig, "sweep", lang)
    return used


if __name__ == "__main__":
    for lang in LANGS:
        setup(lang)
        b = fig_board(lang)
        s = fig_sweep(lang)
    print("board (KB, µs):")
    for k, v in b.items():
        print("  %-5s %-2s %7.3f KB %7.2f µs" % (k[0], k[1], v[0], v[1]))
    for key, d in s.items():
        pts = [p for ps in d.values() for p in ps]
        faster = sum(1 for p in pts if p[1] < 1)
        print("sweep %s: %d points, Yang faster at %d, ratio %.2f–%.2f" % (
            key, len(pts), faster, min(p[1] for p in pts), max(p[1] for p in pts)))
    print("out:", OUT)
