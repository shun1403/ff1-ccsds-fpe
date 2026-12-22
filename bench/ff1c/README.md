# bench/ff1c — FF1 구성의 이식용 C99 판 (x86 · Pi 3B · SAMV71 공통)

임베디드 실측용. 측정 방법은 저장소 최상위 `README.md` 와 논문에 있다. 2026-11-10 작성.

| 파일 | 내용 |
|---|---|
| `ff1c.h` | 공개 API. 힙·예외·`__int128` 없음, 오류는 반환값 `FF1C_E_*` |
| `aes_sw.{h,c}` | 바이트 단위 소프트웨어 AES-128 — `ff1proposed::aes128` 과 같은 절차(S-box 는 엔진 헤더에서 뽑아 옮김) |
| `ff1_fast.inc` | B·D·D32·Dbit (`vs::B`, `v3::AccelZ` 와 같은 절차 + 32비트·비트 묶음 판) |
| `ff1_mp.inc`, `ff1c_mp*.{h,c}` | GMP(mpz, `mpz_init2` 미리 할당) 위의 A·C·Y. 할당 함수 계수기(`ff1c_alloc_count`) |
| `aead.inc` | AES-128-CTR·GCM (엔진 `aesctr::CryptCtr`·`aesgcm::EncryptGcm` 과 같은 절차, AES 키는 미리 확장) |
| `ff1c_sw.c`, `ff1c_mp_sw.c` | 소프트웨어 AES 로 `.inc` 를 만든 판(접미사 `_sw`). 보드의 AES 주변장치 판은 `bench/samv71/fw_bench/ff1c_hw.c` (`_hw`) |
| `test/xcheck.cc` | C++ 참조와 대조(kat · random · full · fullmp · vectors) |
| `ff1c_dec.h`, `ff1_dec.inc`, `ff1c_dec_sw.c` | (2026-12-22) D·D32·Dbit·Dbit64 복호화와 APID cycle-walking(송신 상한 kmax, 수신 역걷기). 측정한 암호화 코드를 바꾸지 않으려고 따로 둔 모듈 |
| `test/roundtrip.c` | (2026-12-22) 복호화·cycle-walking 왕복 검증(2^27 전수, 격자 무작위), capitalone 대조용 암호문 표 — `results/ff1c_decrypt_20261222/` |
| `host/host_bench.c`, `host/run_host_campaign.sh` | x86·Pi 호출별 타이밍(30 rep × 100,000, 워밍업 10,000) |

## 정확성 (x86, 2026-11-10)

- `xcheck kat`: AES-128 FIPS-197 C.1, FF1 NIST SP 800-38G AES-128 예제 #1–#3(radix 10·36, 트윅 있음·없음)을 B·D·D32·A·C·Y 모두 PASS(D32 는 #3 에서 M = 36^10 > 2^24 를 거절해야 PASS). CTR·GCM 은 엔진 vector API 와 P = 1..1024 에서 같음.
- `xcheck random 100000`: radix 2 n=27, 빈 트윅·패킷별 8 B 트윅 각각 B·D·D32·Dbit·A·C·Y 가 `ns3::ff1nist::Ff1EncryptDigits` 와 모두 같음. GMP 구성의 패킷 경로 할당 0(첫 호출부터).
- `xcheck full 12`: 2^27 전 입력에서 D·D32·Dbit == `v3::AccelZ`(빈 트윅, 트윅 0123456789ABCDEF), 불일치 0. 요약값 Σ splitmix64((x≪27)|E(x)) = `a580db4e087e4665`(빈 트윅), `f4848a5a974489e1`(고정 8 B 트윅).
- `xcheck fullmp 12`: 2^27 전 입력에서 A·C·Y(GMP) == `v3::AccelZ`, 불일치 0, 요약값 `a580db4e087e4665`.
- Cortex-M7 -O2 디스어셈블: D 의 암호화 경로에 `__aeabi_uldivmod` 호출 지점 6곳, D32 는 `udiv` 명령만, Dbit 는 나눗셈 없음.

## GMP 6.3.0

`gmp-6.3.0.tar.xz` (gmplib.org) — sha256 `a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898`, GPG 서명 Niels Möller(지문 343C 2FF0 FBEE 5EC2 EDBE F399 F359 9FF8 28C6 7298) 확인. 시스템에는 설치하지 않았다.

| 대상 | 위치 | configure |
|---|---|---|
| x86 | `~/opt/gmp-6.3.0-x86_64` | `--disable-shared --enable-static` (기본 CFLAGS `-O2 -march=alderlake`), `make check` 실패 0 |
| Cortex-M7 | `~/opt/gmp-6.3.0-cm7-{O2,Os}` | `--host=arm-none-eabi --disable-assembly`, `CC="arm-none-eabi-gcc --specs=nosys.specs"`, `CFLAGS=-mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard -O2|-Os -ffunction-sections -fdata-sections` (limb 32비트) |
| Pi 3B | Debian `libgmp-dev 2:6.3.0+dfsg-3` | — |

`mpz_ui_pow_ui` 는 결과 크기를 넉넉하게 어림해 다시 잡으므로 작업 공간을 최소 8 limb 로 잡는다(그보다 작으면 A 의 첫 호출에서 2회 할당이 관측됨).

## 빌드

```bash
GMP=$HOME/opt/gmp-6.3.0-x86_64
cd bench/ff1c && for O in O2 Os; do mkdir -p build/x86-$O && for f in aes_sw ff1c_sw ff1c_common ff1c_mp_sw ff1c_mp_common host/host_bench; do
  gcc -$O -std=c99 -Wall -Wextra -Wpedantic -I . -I $GMP/include -c $f.c -o build/x86-$O/$(basename $f).o; done
  gcc build/x86-$O/*.o $GMP/lib/libgmp.a -lm -o build/x86-$O/host_bench; done
# 대조 프로그램: test/xcheck.cc 머리말 참조(엔진·review 헤더 경로와 libgmp.a 링크)
```

## 추가 (2026-11-20): AES-256 · radix·n 스윕 · 코드 크기·스택

- **AES-256:** `aes256_sw`(aes_sw.h/.c, 키 확장은 `aesx::AES256` 과 같은 절차)로 같은 `.inc` 를 한 번 더 만든 판이다.
  - `ff1c_sw256.c`, `ff1c_mp_sw256.c` 가 접미사 `_sw256` 함수를 만든다.
  - 보드 판은 `bench/samv71/fw_bench/ff1c_hw256.c` (`_hw256`) 다.
- **정확성 (x86):**
  - `xcheck kat256` 의 항목:
    - FIPS-197 C.3;
    - FF1-AES256 예제 #7–#9 (B·D·D32·A·C·Y, D32 는 #9 를 거절);
    - GCM 시험 사례 1·2·13·14;
    - CTR-256 대조.
  - `xcheck random256 100000`: 7 개 구성이 `gen::A<aesx::AES256>` 와 같다 (빈 트윅·8 B, GMP 할당 0).
- **radix·n 격자 (심사 R2-C1c):** `host/sweep_grid.txt` 에 radix 10 개, 66 점이 있다.
  - `xcheck grid 2000 ../../host/sweep_grid.txt` 는 점마다 무작위 2,000 개를 빈 트윅·8 B 트윅으로 대조한다.
    - A·B·C·D·D32·Dbit·Y 가 `Ff1EncryptDigits` 와 같은지 본다.
    - 조건 (9)·2^24·Dbit 범위 밖에서 해당 구성이 거절하는지 본다.
    - GMP 할당이 0 인지 본다.
  - 결과는 132 줄 모두 PASS 다 (`results/ff1c_x86_sweep/xcheck_grid_2000.log`).
- **타이밍:**
  - `host_bench <mode> <tw> [N] [rep] [radix] [n] [keybits]` 다.
  - `host/run_sweep_campaign.sh` 의 PARTS 는 `sweep`·`aes256` 이다.
  - 빌드 폴더는 `build/<plat>v2-O2|Os` 이고, `ff1c_sw256.c`·`ff1c_mp_sw256.c` 를 더 링크한다.
    ```
    GMP=$HOME/opt/gmp-6.3.0-x86_64; for O in O2 Os; do mkdir -p build/x86v2-$O; for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common host/host_bench; do gcc -$O -std=c99 -Wall -Wextra -Wpedantic -I . -I $GMP/include -c $f.c -o build/x86v2-$O/$(basename $f).o; done; gcc build/x86v2-$O/*.o $GMP/lib/libgmp.a -lm -o build/x86v2-$O/host_bench; done
    ```
  - Pi: `host/pi_sweep_campaign.sh` 가 부팅 소음 대기 → `build/piv2-*` 빌드 → 11-19 판 틀과 A/B 대조 (±3 %, sink 같음) → `run_sweep_campaign.sh` 순서로 돈다 (2026-11-23).
  - 집계: `python3 host/aggregate_sweep.py <결과 폴더>` → `summary.csv`, `summary.md` (스윕 표, AES-128 대 256 표, 2×2 요인 로그 분해).
  - **측정 틀 주의 (2026-11-20):** 첫 판 `host_bench.c` 는 키 일정·세션·출력 버퍼를 `main` 의 스택에 두었다.
    - 라이브러리 기계어가 같은데도(objdump 로 확인) x86 에서 호출마다 약 0.3 µs 느렸다 (D +10 %, ctr +17 %).
    - 정적 저장소로 옮기니 11-10 판 틀(`build/x86-O2`)과 같은 값이 나왔다 (18 구성 모두 ±2.6 % 안, 출력 같음).
    - 그 판으로 잰 캠페인은 무효로 하고 쓰지 않았다.
    - 틀을 바꾸면 같은 시각·같은 코어에서 예전 틀과 번갈아 돌려 값이 같은지 먼저 본다.
- **코드 크기·스택 (x86·Pi):** `host/size_probe_host.c` 와 `host/run_size_probe.sh` 를 쓴다.
  - 코드 크기는 구성 하나만 링크한 프로그램 − 빈 프로그램이다.
    - nm 기호 크기 합을 본다. 정적 GMP 빌드의 `.text` 섹션 크기는 정렬 채움으로 흔들리기 때문이다.
  - 스택은 전용 스택 스레드에서 호출 직전 SP 아래를 칠해 잰 깊이 − 빈 호출이고, 바닥값은 256 B 다.

## 추가 (2026-12-06): Dbit64 — 비트 묶음 경로를 20 ≤ n ≤ 64 로

- **왜:** 카운터 은닉 설계(APID ‖ ST ‖ SST ‖ Seq Count [‖ MTC] = 41·57비트)와 경로 지침 표 첫 줄(기수 2 에서 비트 묶음)의 n 범위.
- **무엇:** `ff1_Dbit64_init/encrypt` (`ff1_fast.inc`, 구조체 `ff1_Dbit64`, 입력·출력 `uint64_t`). 반쪽 ≤ 32 비트 → b ≤ 4, d = 8 이라 S = R[0..7] 그대로(추가 AES 없음), y = R[4..7] 의 하위 m 비트. 마스크는 `1ull` 로 만든다(m = 32).
- **기존 `Dbit` 는 고치지 않았다:** 논문 수치를 낸 함수다. x86 -O2 에서 `ff1c_sw.o`·`ff1c_sw256.o` 의 기존 함수 22 개 기계어가 바뀌지 않았음을 objdump 로 확인했다.
- **정확성 (`results/ff1c_x86_dbit64/*.log`):**
  - `xcheck dbit64 10000`: n = 20..64 × 트윅 0·4·8 B × 키 2 개, 2,702,160 회가 C++ NIST·GMP A·D 와 같고 n ≤ 32 에서 Dbit 와 같다.
  - `xcheck fulldbit64 16`: n = 27 의 2^27 전 입력에서 Dbit64 == Dbit.
  - `xcheck dbit64dump 100 | python3 ../../test/dbit64_pycmp.py`: 독립 Python FF1 과 14,580 개 같다.
  - 회귀: `kat`, `random 100000`, `grid 2000` 모두 기존과 같이 PASS.
- **보드용:** `xcheck vectorswide > ../../../samv71/fw_bench/ff1c_vectors_wide.h` (WIDE 명령의 출력 요약값). xcheck 는 `ff1c_sw256.o`·`ff1c_mp_sw256.o` 도 링크하고 `-lcrypto` 를 붙인다(빌드 폴더 `build/x86-dbit64`).
- **타이밍:** `host_bench Dbit64 <0|4|8> N rep 2 <n>`. 트윅 4 는 Dbit64 의 에포크 트윅 길이용(패킷별 8 B 트윅의 앞 4 B). 틀은 `build/x86v3-O2` 이고, 11-20 스윕 틀과의 A/B 는 `results/ff1c_x86_dbit64/ab_runs.csv`.

## 고침 (2026-12-09): B·D·D32 는 반쪽을 정수로 둔다

- **왜:** 논문의 알고리즘 1(표 3)과 Yang 재구현(Y)은 Feistel 반쪽을 정수로 둔 채 라운드를 돌고, 자릿수 ↔ 정수 변환은 입력과 출력에서만 한다. 그런데 B·D·D32 는 C++ 엔진(`vs::B`, `v3::AccelZ`)을 줄 단위로 옮겨, 라운드마다 `NUM(B)`, `NUM(A)`, `STR(C)`를 했다(라운드당 변환 3회, `% radix`·`/ radix` 가 자릿수마다). 2026-12-09 에 찾았다.
- **무엇:** `ff1_fast.inc` 의 `ff1_B_encrypt`, `ff1_D_encrypt`, `ff1_D32_encrypt` 만 고쳤다. 라운드의 `c = (A + y) mod M` 은 A < M, y < M 이라 한 번 빼기로 한다(Y 와 같음). 출력은 같다. 2026-12-07 까지의 캠페인(`results/ff1c_x86`, `ff1c_x86_sweep`, `ff1c_x86_dbit64`, `ff1c_pi*`, `results_samv71/…`)은 고치기 전 판으로 잰 것이다.
- **정확성 (x86):** `kat` 28 PASS, `random 100000`, `kat256`, `random256 100000`, `grid 2000` 132 줄, `dbit64 10000` (2,702,160 회, 실패 0), `full 12` (2^27 전수, 요약값 `a580db4e087e4665`·`f4848a5a974489e1` 로 이전과 같음) 모두 PASS.
- **2026-12-10 추가 고침:** 보드 QUICK 에서 B hw 가 D hw 보다 빨라 디스어셈블했더니, `D_str_`·`D32_str_` 가 출력 `Y` 에 쓸 때마다 `s->radix` 를 다시 읽어(포인터 별칭) 자릿수마다 나눗셈을 두 번 했다(보드 `__aeabi_uldivmod`, x86 `div`, D32 `udiv`). radix 를 지역 변수로 읽어 `q = x / r; 나머지 = x − q·r` 로 고쳤다(출력 같음). 정확성 기록은 `results/ff1c_x86_intfix2_20261210/xcheck/` (12-09 와 같은 항목). 12-09 의 x86·Pi 재측정은 이 고침 전 판이라 다시 쟀다(아래).
- **2026-12-10 같은 날 두 번째 고침 (Q 버퍼):** D·D32·Dbit·Dbit64 는 라운드마다 `uint8_t Q[FF1C_QMAX] = {0}` 로 64 B 를 모두 0 으로 채웠다. B 와 GMP 구성은 쓰는 `ql` B 만 채운다. 보드 -O2 에서는 이것이 newlib-nano 의 바이트 반복 `memset(Q, 0, 64)` 가 되어 고정폭 경로만 느려졌다. `memset(Q, 0, s->ql)` 로 맞췄다(출력 같음, Dbit·Dbit64 도 바뀜). 보드 QUICK: Dbit hw 13.2 → 10.1 µs, D hw 42.4 → 38.1 µs (빠른 확인용 예비 값).
- **다시 잰 결과:** x86 `results/ff1c_x86_intfix2_20261210/`, Pi `results/ff1c_pi_intfix2_20261212/`(보드를 빼고 재부팅한 뒤), 보드 `results_samv71/fw_bench/intfix_20261210/`·`results_samv71/code_size_intfix_20261210/`. 12-09 판으로 잰 `results/ff1c_x86_intfix_20261209/`·`results/ff1c_pi_intfix_20261209/` 는 이것으로 대체되었다. 위 "Cortex-M7 -O2 디스어셈블" 의 `__aeabi_uldivmod` 호출 지점 6곳은 2026-11-10 판에서 센 값이다.

## Yk: 청크 상수를 세션에서 계산한 Yang 재구현 (2026-12-18, 분석용)

- Y(`ff1_mp.inc`)는 청크 크기 c 를 암호화마다 4번(`ff1c_chunk_c`) 다시 구하고 STR 에서 radix^take 를 자릿수만큼 곱해 만든다. Yang et al. 은 c 를 상수로 둔다.
- `-DFF1C_YK` 로 빌드하면 `ff1_Yk_init_*`·`ff1_Yk_encrypt_*`(세션 `ff1_yksess` 에 c 와 radix^k, k ≤ c)와 `host_bench` 모드 `Yk` 가 생긴다. 출력은 Y 와 같다.
  플래그 없이 빌드하면 기계어가 바뀌지 않는다(`ff1c_mp_sw*.o`·`host_bench.o` 바이트 동일). 논문 표의 Y 는 이 플래그 없는 코드다.
- 정확성: `test/yk_check.c` (FF1C_YK 빌드) — 격자 68 점 × 트윅 0·8 × 20,000 입력에서 Yk = Y, 할당 0.
- 시간: `host/run_yk_campaign.sh` (Y·Yk·D, 68 점 × 5 회) → `results/ff1c_x86_yk_20261218/`; 보드는 `../samv71` 의 `YK` 명령.
- 빌드: `GMP=$HOME/opt/gmp-6.3.0-x86_64; T=build/yk_20261218/x86-O2; for f in aes_sw ff1c_sw ff1c_sw256 ff1c_common ff1c_mp_sw ff1c_mp_sw256 ff1c_mp_common host/host_bench test/yk_check; do gcc -O2 -std=c99 -Wall -Wextra -Wpedantic -DFF1C_YK -I . -I $GMP/include -c $f.c -o $T/$(basename $f).o; done`
  그 뒤 `host_bench`·`yk_check` 를 각각 링크(`$GMP/lib/libgmp.a -lm`).
