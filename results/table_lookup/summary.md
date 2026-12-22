# 표 조회 대안: 표 크기와 초기화 시간 (심사 R2-C6c-2) — 기존 측정값으로 계산

- 패스별 트윅(패스 안 고정)일 때만 쓸 수 있다. 같은 패스 안에서 같은 튜플은 같은 암호문이 되므로 A1 (암호문 같음) 연결을 막지 못한다.
- 송신 표 = (평문, 암호문) uint32 쌍을 평문 순으로 정렬, 8N B, 조회는 이진 탐색 ⌈log2 N⌉ 회 비교 (조회 시간은 재지 않음).
- 초기화 시간 = N × 패킷당 FF1 평균 시간 (트윅 8 B, -O2, 보드는 캐시 warm) × 2048/2046. 정렬 시간은 넣지 않음.
- 보드 SRAM 384 KB 대비 표 크기를 함께 적는다.

## 1. 표 크기

| 튜플 수 N | 송신 표 8N | 보드 SRAM 대비 | 이진 탐색 비교 수 |
|---|---|---|---|
| 23 | 184 B | 0.05 % | 5 |
| 100 | 800 B | 0.20 % | 7 |
| 1,000 | 7.8 KiB | 2.03 % | 10 |
| 10,000 | 78.1 KiB | 20.35 % | 14 |

N = 23 은 논문 V-B3 합성 트래픽(5 APID, 600 s)의 평균 튜플 수다. 임무의 실제 N 은 (APID 수) × (쓰는 서비스 (ST,SST) 수) 로 정해진다.

## 2. 패스마다 표를 새로 만드는 시간 (세션 초기화)

| 플랫폼 | 구성 | 패킷당 µs | N = 23 | N = 100 | N = 1,000 | N = 10,000 |
|---|---|---|---|---|---|---|
| Pi 3B | NIST FF1 (GMP) | 102.82 | 2.4 ms | 10.3 ms | 102.9 ms | 1.0 s |
| Pi 3B | Yang (GMP) | 40.91 | 942 µs | 4.1 ms | 40.9 ms | 409.5 ms |
| Pi 3B | Accelerated (uint64) | 34.74 | 800 µs | 3.5 ms | 34.8 ms | 347.8 ms |
| Pi 3B | Accelerated (radix-2 bit) | 30.89 | 711 µs | 3.1 ms | 30.9 ms | 309.2 ms |
| SAMV71 AES hw | NIST FF1 (GMP) | 203.83 | 4.7 ms | 20.4 ms | 204.0 ms | 2.0 s |
| SAMV71 AES hw | Yang (GMP) | 58.14 | 1.3 ms | 5.8 ms | 58.2 ms | 582.0 ms |
| SAMV71 AES hw | Accelerated (uint64) | 74.09 | 1.7 ms | 7.4 ms | 74.2 ms | 741.6 ms |
| SAMV71 AES hw | Accelerated (uint32) | 27.41 | 631 µs | 2.7 ms | 27.4 ms | 274.3 ms |
| SAMV71 AES hw | Accelerated (radix-2 bit) | 13.11 | 302 µs | 1.3 ms | 13.1 ms | 131.2 ms |
| SAMV71 AES sw | NIST FF1 (GMP) | 414.40 | 9.5 ms | 41.5 ms | 414.8 ms | 4.1 s |
| SAMV71 AES sw | Yang (GMP) | 168.54 | 3.9 ms | 16.9 ms | 168.7 ms | 1.7 s |
| SAMV71 AES sw | Accelerated (uint64) | 182.41 | 4.2 ms | 18.3 ms | 182.6 ms | 1.8 s |
| SAMV71 AES sw | Accelerated (uint32) | 132.99 | 3.1 ms | 13.3 ms | 133.1 ms | 1.3 s |
| SAMV71 AES sw | Accelerated (radix-2 bit) | 119.98 | 2.8 ms | 12.0 ms | 120.1 ms | 1.2 s |
| x86 | NIST FF1 (GMP) | 8.29 | 191 µs | 830 µs | 8.3 ms | 83.0 ms |
| x86 | Yang (GMP) | 2.76 | 64 µs | 276 µs | 2.8 ms | 27.6 ms |
| x86 | Accelerated (uint64) | 2.97 | 68 µs | 297 µs | 3.0 ms | 29.7 ms |
| x86 | Accelerated (radix-2 bit) | 2.03 | 47 µs | 203 µs | 2.0 ms | 20.3 ms |

## 3. 전체 도메인 표 (유효 평문 2046·2^16 = 134,086,656 개)

- 크기: 평문 색인으로 암호문만 두면 4 B × 2^27 = 512.0 MiB (송신용), 역표도 같은 크기 (수신용). 보드 SRAM 의 약 1,365 배라 탑재 불가, 지상에서만 가능.
- 초기화 시간 (보드에서 2^27 전체를 실제로 돈 시간, `results_samv71/fw_bench/sweeps_20261111.md`): Dbit 주변장치 AES 빈 트윅 1,603 s, 트윅 8 B 1,786 s, D 소프트웨어 AES 트윅 8 B 24,650 s.
- 계산: Pi 3B Accelerated (uint64) 77.7 분, Pi 3B Accelerated (radix-2 bit) 69.1 분, x86 Accelerated (uint64) 6.6 분, x86 Accelerated (radix-2 bit) 4.5 분.

## 4. 패킷별 트윅에서는 표를 쓸 수 없다

트윅 값마다 표가 따로 필요하다. 트윅을 SPP Packet Sequence Count (14 비트) 로 잡아도 2^14 개 표가 든다.

| 튜플 수 N | 표 전체 2^14 × 4N B | 보드 SRAM 대비 |
|---|---|---|
| 23 | 1.4 MiB | 4 배 |
| 100 | 6.2 MiB | 17 배 |
| 1,000 | 62.5 MiB | 167 배 |
| 10,000 | 625.0 MiB | 1,667 배 |

CUC 시각(6 B) 트윅이면 트윅 값이 2^48 개라 표는 불가능하다. 그래서 패킷별 트윅 모드에서는 패킷마다 FF1 을 계산해야 하고,
가속의 의미는 이 모드에서 나온다 (심사 R2-C6c 의 지적과 같다).

