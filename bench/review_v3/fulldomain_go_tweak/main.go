// main.go — (2026-12-22) 전체 도메인(2^27) 독립 구현 대조를 키와 트윅을 바꿔 다시 한다: github.com/capitalone/fpe/ff1 v1.2.1
// 사용: go run . <우리 암호문 표.bin> <키 hex 32> <트윅 hex | ->
// 입력 표는 bench/ff1c/test/roundtrip.c 의 "table" 이 만든다(Dbit, radix 2, n = 27; 2^27 × uint32 LE, 인덱스 x = 평문).
// 각 x 를 27자 '0'/'1' 문자열(MSB 먼저)로 capitalone FF1 (radix 2, 같은 키·트윅) 암호화해 비교하고,
// capitalone 출력이 순열인지(중복 없음)도 비트셋으로 확인한다. 정확성 검사이며 시간 측정이 아니다.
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
	if len(os.Args) != 4 {
		fmt.Fprintln(os.Stderr, "usage: fulldomaintweak <table.bin> <key hex> <tweak hex | ->")
		os.Exit(2)
	}
	start := time.Now()
	raw, err := os.ReadFile(os.Args[1])
	if err != nil || len(raw) != 4*N {
		panic(fmt.Sprint("bad input ", err, len(raw)))
	}
	key, err := hex.DecodeString(os.Args[2])
	if err != nil || len(key) != 16 {
		panic("bad key")
	}
	tweak := []byte{}
	if os.Args[3] != "-" {
		if tweak, err = hex.DecodeString(os.Args[3]); err != nil {
			panic("bad tweak")
		}
	}
	T := runtime.NumCPU()
	out := make([]uint32, N)
	var mismatch int64
	var wg sync.WaitGroup
	for id := 0; id < T; id++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			c, err := ff1.NewCipher(2, len(tweak), key, tweak)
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
	fmt.Printf("key=%s tweak=%s (t=%d) goroutines=%d domain=2^27=%d elapsed=%.1fs\n", os.Args[2], os.Args[3], len(tweak), T, N, time.Since(start).Seconds())
	fmt.Printf("capitalone/fpe v1.2.1 vs C bit-packed path: mismatches %d / %d\n", mismatch, N)
	fmt.Printf("capitalone output permutation: duplicates %d, distinct %d / %d\n", dup, distinct, N)
	if mismatch == 0 && dup == 0 && distinct == N {
		fmt.Println("RESULT: PASS")
	} else {
		fmt.Println("RESULT: FAIL")
	}
}
