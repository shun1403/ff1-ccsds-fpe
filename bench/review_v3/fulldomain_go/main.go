// main.go — 전체 도메인(2^27) 독립 구현 비교: github.com/capitalone/fpe/ff1 v1.2.1
// 입력: fulldomain.cc 가 저장한 우리 암호문 표 (2^27 × uint32 LE, 인덱스 x = 평문).
// 각 x 를 27자 '0'/'1' 문자열(MSB 먼저)로 capitalone FF1 (radix 2, 빈 트윅, 같은 키) 암호화 → 우리 값과 비교.
// 같은 결과로 capitalone 출력의 순열성(중복 없음)도 비트셋으로 확인.
package main

import (
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/capitalone/fpe/ff1"
)

const N = 1 << 27

func main() {
	start := time.Now()
	raw, err := os.ReadFile(os.Args[1])
	if err != nil || len(raw) != 4*N {
		panic(fmt.Sprint("bad input ", err, len(raw)))
	}
	key, _ := hex.DecodeString("2B7E151628AED2A6ABF7158809CF4F3C")
	T := runtime.NumCPU()
	out := make([]uint32, N)
	var mismatch int64
	var wg sync.WaitGroup
	for id := 0; id < T; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := ff1.NewCipher(2, 0, key, []byte{})
			if err != nil {
				panic(err)
			}
			var local int64
			buf := make([]byte, 27)
			for x := id; x < N; x += T {
				for i := 0; i < 27; i++ {
					buf[i] = '0' + byte((x>>(26-i))&1)
				}
				ct, err := c.Encrypt(string(buf))
				if err != nil {
					panic(err)
				}
				v, _ := strconv.ParseUint(ct, 2, 32)
				out[x] = uint32(v)
				if uint32(v) != binary.LittleEndian.Uint32(raw[4*x:]) {
					local++
				}
			}
			atomic.AddInt64(&mismatch, local)
		}(id)
	}
	wg.Wait()
	seen := make([]uint64, N/64)
	var dup, distinct int64
	for x := 0; x < N; x++ {
		y := out[x]
		m := uint64(1) << (y & 63)
		if seen[y>>6]&m != 0 {
			dup++
		}
		seen[y>>6] |= m
	}
	for _, w := range seen {
		for ; w != 0; w &= w - 1 {
			distinct++
		}
	}
	fmt.Printf("goroutines=%d  domain=2^27=%d  elapsed=%.1fs\n", T, N, time.Since(start).Seconds())
	fmt.Printf("capitalone/fpe vs ours (Accelerated FF1 0할당) 불일치: %d / %d\n", mismatch, N)
	fmt.Printf("capitalone 출력 순열성: 중복 %d, 서로 다른 출력 %d / %d\n", dup, distinct, N)
}
