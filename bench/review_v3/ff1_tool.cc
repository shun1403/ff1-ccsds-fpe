// ff1_tool.cc — 27비트 식별자 FF1 암호화 도구 (Accelerated FF1 0할당, v3::AccelZ)
// 표준입력 한 줄: "<x> [tweak_hex]"  (x = APID<<16 | ST<<8 | SST, 0 ≤ x < 2^27)
// 표준출력 한 줄: "<y>"  (FF1 암호문, 같은 비트 배치). tweak_hex 가 없으면 빈 트윅(세션 1개 재사용).
// 키: 시뮬레이터 기본 키 000102030405060708090a0b0c0d0e0f
#include <cstdio>
#include <iostream>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include "ff1_all.h"

int main() {
    auto k16 = ff1proposed::parse_key_hex("000102030405060708090a0b0c0d0e0f");
    aesx::AES128 aes(k16);
    v3::AccelZ<aesx::AES128> Z0(aes, 2, 27, {});
    std::string line;
    uint32_t d[27], y[27];
    while (std::getline(std::cin, line)) {
        std::istringstream is(line);
        uint32_t x; std::string th;
        is >> x >> th;
        for (int i = 0; i < 27; ++i) d[i] = (x >> (26 - i)) & 1u;
        if (th.empty()) Z0.encrypt(d, y);
        else { v3::AccelZ<aesx::AES128> Z(aes, 2, 27, ns3::ff1nist::ParseHex(th)); Z.encrypt(d, y); }
        uint32_t o = 0; for (int i = 0; i < 27; ++i) o = (o << 1) | y[i];
        printf("%u\n", o);
    }
    return 0;
}
