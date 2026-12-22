#!/usr/bin/env python3
"""ff1_ref.py — NIST SP 800-38G FF1 (알고리즘 7) 의 독립 Python 구현 (2026-12-05, 카운터 은닉 가능성 검사용).

C 구현(bench/ff1c)과 코드를 나누지 않는다. AES 는 cryptography 의 AES-ECB 만 쓴다.
  python3 ff1_ref.py selftest                 NIST SP 800-38G AES-128 예제 1–3
  python3 ff1_ref.py cmp <n> < pairs.txt      "<x 16진> <y 16진>" 줄마다 radix 2, n 비트, 빈 트윅, 키 000102…0f 로 대조
"""
import sys

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes


class FF1:
    def __init__(self, key, radix):
        self.enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
        self.radix = radix

    def _aes(self, blk):
        return self.enc.update(blk)

    def _prf(self, X):
        y = bytes(16)
        for j in range(0, len(X), 16):
            y = self._aes(bytes(a ^ b for a, b in zip(y, X[j:j + 16])))
        return y

    def _num(self, digits):
        x = 0
        for d in digits:
            x = x * self.radix + d
        return x

    def _str(self, x, m):
        out = [0] * m
        for i in range(m - 1, -1, -1):
            out[i] = x % self.radix
            x //= self.radix
        return out

    def encrypt(self, X, T=b""):
        radix, n, t = self.radix, len(X), len(T)
        u, v = n // 2, n - n // 2
        A, B = list(X[:u]), list(X[u:])
        b = ((radix ** v - 1).bit_length() + 7) // 8          # ⌈⌈v·log2 radix⌉ / 8⌉
        d = 4 * ((b + 3) // 4) + 4
        P = bytes([1, 2, 1]) + radix.to_bytes(3, "big") + bytes([10, u % 256]) + n.to_bytes(4, "big") + t.to_bytes(4, "big")
        for i in range(10):
            Q = T + bytes((-t - b - 1) % 16) + bytes([i]) + self._num(B).to_bytes(b, "big")
            R = self._prf(P + Q)
            S = R
            j = 1
            while len(S) < d:
                S += self._aes(bytes(a ^ c for a, c in zip(R, j.to_bytes(16, "big"))))
                j += 1
            y = int.from_bytes(S[:d], "big")
            m = u if i % 2 == 0 else v
            c = (self._num(A) + y) % (radix ** m)
            A, B = B, self._str(c, m)
        return A + B


def _digits(s):
    return [int(ch, 36) for ch in s]


def _text(ds):
    return "".join("0123456789abcdefghijklmnopqrstuvwxyz"[d] for d in ds)


def selftest():
    k = bytes.fromhex("2B7E151628AED2A6ABF7158809CF4F3C")
    cases = [(10, "", "0123456789", "2433477484"),
             (10, "39383736353433323130", "0123456789", "6124200773"),
             (36, "3737373770717273373737", "0123456789abcdefghi", "a9tv40mll9kdu509eum")]
    ok = True
    for radix, tw, pt, ct in cases:
        got = _text(FF1(k, radix).encrypt(_digits(pt), bytes.fromhex(tw)))
        print(f"radix={radix} tweak={tw or '(빈)'} {pt} -> {got} 기대 {ct} {'OK' if got == ct else 'FAIL'}")
        ok &= got == ct
    return ok


def cmp(n):
    f = FF1(bytes(range(16)), 2)
    tot = bad = 0
    for line in sys.stdin:
        if not line.strip():
            continue
        xs, ys = line.split()
        x, y = int(xs, 16), int(ys, 16)
        X = [(x >> (n - 1 - i)) & 1 for i in range(n)]
        Y = f.encrypt(X)
        yy = 0
        for d in Y:
            yy = (yy << 1) | d
        tot += 1
        bad += yy != y
    print(f"cmp n={n}: {tot} 개 중 불일치 {bad}")
    return bad == 0 and tot > 0


if __name__ == "__main__":
    if sys.argv[1] == "selftest":
        sys.exit(0 if selftest() else 1)
    if sys.argv[1] == "cmp":
        sys.exit(0 if cmp(int(sys.argv[2])) else 1)
