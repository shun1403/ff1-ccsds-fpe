# 보드 코드 크기: AES-CMAC 추가 (2026-12-05, R2-C6d)

`bench/samv71/size_probe/build_probe.sh` (OUT=이 폴더). 구성 하나만 링크한 펌웨어 − CFG_NONE 펌웨어의 .text·.data·.bss 차이다(보드에 올리지 않음).
`cmac` = 서브키 초기화 `aes_cmac_init_*` + 128 B 태그 `aes_cmac_*` 와 그것이 쓰는 AES. 하드웨어 AES 는 블록마다 주변장치 ECB 를 부른다.

- 기존 92 행(code_size_v2 와 같은 구성)은 .text 가 code_size_v2 와 모두 같다. CMAC 함수를 더해도 다른 구성의 크기는 바뀌지 않았다(gc-sections).
- "CMAC 만"과 "Dbit + CMAC" 열은 이 표에서 계산한 값이다.

| 최적화 | 키 | AES | cmac .text (B) | AES 만 (B) | CMAC 만 = cmac − AES (B) | Dbit (B) | Dbit + CMAC, AES 공유 (B) | cmac .bss (B) |
|---|---|---|---|---|---|---|---|---|
| -O2 | 128 | hw | 660 | 156 | 504 | 644 | 1,148 | 32 |
| -O2 | 128 | sw | 1,568 | 1,136 | 432 | 1,560 | 1,992 | 208 |
| -O2 | 256 | hw | 692 | 188 | 504 | 676 | 1,180 | 32 |
| -O2 | 256 | sw | 1,668 | 1,228 | 440 | 1,660 | 2,100 | 272 |
| -Os | 128 | hw | 648 | 228 | 420 | 696 | 1,116 | 32 |
| -Os | 128 | sw | 1,280 | 940 | 340 | 1,368 | 1,708 | 208 |

- 비교 (같은 표, -O2, AES-128): ctr hw 328 / sw 1,292, gcm hw 848 / sw 1,804, gcmhw 436 B.
- cmac 의 .bss 32 B 는 서브키 K1·K2(정적 변수)다. sw 의 나머지는 AES 키 일정이다.
