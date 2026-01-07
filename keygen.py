#!/usr/bin/env python3
"""
keygen.py
RSA key generator (simple, pure-Python).
Saves:
 - public_key.json  -> {"n": ..., "e": ...}
 - private_key.json -> {"n": ..., "d": ..., "p": ..., "q": ...}

Usage:
    python keygen.py [bits]
Default bits = 2048
"""
import sys, os, json, random
from hashlib import sha256
from math import gcd

# Miller-Rabin primality test
def is_probable_prime(n, k=40):
    if n < 2: return False
    small_primes = [2,3,5,7,11,13,17,19,23,29]
    for p in small_primes:
        if n % p == 0:
            return n == p
    # write n-1 as d*2^s
    s = 0
    d = n-1
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = random.randrange(2, n-1)
        x = pow(a, d, n)
        if x == 1 or x == n-1:
            continue
        for __ in range(s-1):
            x = pow(x, 2, n)
            if x == n-1:
                break
        else:
            return False
    return True

def generate_prime(bits):
    assert bits >= 16
    while True:
        # ensure top bit set for bit-length and odd
        p = random.getrandbits(bits) | (1 << (bits-1)) | 1
        if is_probable_prime(p):
            return p

def modinv(a, m):
    # Python 3.8+ supports pow(a, -1, m)
    try:
        return pow(a, -1, m)
    except TypeError:
        # Extended Euclid
        def egcd(a,b):
            if b==0:
                return (1,0,a)
            x,y,g = egcd(b, a%b)
            return (y, x - (a//b)*y, g)
        x,y,g = egcd(a,m)
        if g != 1:
            raise Exception("No modular inverse")
        return x % m

def main():
    bits = int(sys.argv[1]) if len(sys.argv) > 1 else 2048
    print(f"Generating two {bits//2}-bit primes (this may take a while)...")
    p = generate_prime(bits//2)
    q = generate_prime(bits//2)
    while q == p:
        q = generate_prime(bits//2)
    n = p * q
    phi = (p-1)*(q-1)
    e = 65537
    if gcd(e, phi) != 1:
        # fallback choose another e
        e = 3
        while gcd(e, phi) != 1:
            e += 2
    d = modinv(e, phi)
    pub = {"n": n, "e": e}
    priv = {"n": n, "d": d, "p": p, "q": q}
    with open("public_key.json", "w") as f:
        json.dump(pub, f)
    with open("private_key.json", "w") as f:
        json.dump(priv, f)
    print("Keys generated:")
    print("  public_key.json")
    print("  private_key.json")
    print("Keep private_key.json secret!")

if __name__ == "__main__":
    main()