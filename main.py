"""
TP RSA N°2 — implementation, attacks and timing comparison.

    1. No imposed language → we use Python.
    2. Choose a text to encrypt / sign.
    3. Digitise the text in blocks then apply the RSA function
       (mirrors the Mathematica SHIFT example).
    4. Exhaustive attack (counterpart of UNSHIFT for Caesar).
    5. Statistical attack.
    6. Compare computation times.

    p = 103, q = 113   →   n = 11639,  φ(n) = 11424
    Public exponent b = 19,  Private exponent a = 9019
    Plaintext example: x = 93  →  y = 3808  →  back to 93.
    Worked text example: CRYPTOLOGIE   (A=00, B=01, … Z=25)
        digits  : 02 17 24 15 19 14 11 14 06 08 04 (01 pad)
        4-digit blocks: 0217 2415 1914 1114 0608 0401
"""
from __future__ import annotations

import math
import random
import string
import time
from collections import Counter
from dataclasses import dataclass


# =====================================================================
# 1.  Number-theory helpers
# =====================================================================

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Returns (g, u, v) such that g = u*a + v*b and g = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    g, u1, v1 = extended_gcd(b, a % b)
    return g, v1, u1 - (a // b) * v1


def modinv(a: int, m: int) -> int:
    """Modular inverse of a mod m.  Raises ValueError if it doesn't exist."""
    g, u, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"{a} has no inverse modulo {m}")
    return u % m


def is_prime(n: int) -> bool:
    """Deterministic trial-division primality test — fine for the sizes we use."""
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0:
        return False
    i = 3
    while i * i <= n:
        if n % i == 0:
            return False
        i += 2
    return True


def random_prime(low: int, high: int, rng: random.Random) -> int:
    """Uniform random prime in [low, high]."""
    while True:
        candidate = rng.randrange(low | 1, high + 1, 2)
        if is_prime(candidate):
            return candidate


# =====================================================================
# 2.  Text digitisation (A=00, B=01, ..., Z=25, space=26)
# =====================================================================

ALPHA = string.ascii_uppercase + " "      # 27 symbols, codes 00..26
_INDEX = {c: i for i, c in enumerate(ALPHA)}


def digitise(text: str) -> str:
    """Map text to a contiguous string of 2-digit codes (uppercase only)."""
    text = text.upper()
    return "".join(f"{_INDEX[c]:02d}" for c in text if c in _INDEX)


def undigitise(digits: str) -> str:
    """Inverse of `digitise`.  Ignores a trailing odd digit, if any."""
    out = []
    for i in range(0, len(digits) - len(digits) % 2, 2):
        code = int(digits[i:i + 2])
        if 0 <= code < len(ALPHA):
            out.append(ALPHA[code])
    return "".join(out)


def to_blocks(digits: str, block_digits: int) -> list[int]:
    """Split a digit string into integer blocks of width `block_digits`,
    pad-right with the code for space (26 → '26') if needed."""
    pad = (-len(digits)) % block_digits
    digits = digits + "26" * (pad // 2) + ("6" if pad % 2 else "")
    return [int(digits[i:i + block_digits]) for i in range(0, len(digits), block_digits)]


def from_blocks(blocks: list[int], block_digits: int) -> str:
    """Inverse of `to_blocks`."""
    return "".join(f"{b:0{block_digits}d}" for b in blocks)


# =====================================================================
# 3.  RSA — keygen, encrypt, decrypt, sign, verify
# =====================================================================

@dataclass(frozen=True)
class RSAKey:
    n: int        # modulus
    e: int        # public exponent
    d: int        # private exponent
    p: int        # prime factor (kept for inspection / attacks)
    q: int        # prime factor

    @property
    def phi(self) -> int:
        return (self.p - 1) * (self.q - 1)

    @property
    def public(self) -> tuple[int, int]:
        return (self.n, self.e)

    @property
    def private(self) -> tuple[int, int]:
        return (self.n, self.d)


def generate_key(prime_low: int, prime_high: int, *, e: int | None = None,
                 rng: random.Random | None = None) -> RSAKey:
    """Generate an RSA key whose primes lie in [prime_low, prime_high]."""
    rng = rng or random.Random()
    p = random_prime(prime_low, prime_high, rng)
    q = random_prime(prime_low, prime_high, rng)
    while q == p:
        q = random_prime(prime_low, prime_high, rng)
    n = p * q
    phi = (p - 1) * (q - 1)
    if e is None:
        while True:
            e = rng.randrange(3, phi, 2)
            if math.gcd(e, phi) == 1:
                break
    elif math.gcd(e, phi) != 1:
        raise ValueError(f"e={e} is not coprime to phi(n)={phi}")
    d = modinv(e, phi)
    return RSAKey(n=n, e=e, d=d, p=p, q=q)


def _block_size(n: int) -> int:
    """Largest even k such that 10^k < n  →  block fits comfortably below n."""
    k = 0
    while 10 ** (k + 2) < n:
        k += 2
    return max(k, 2)


def encrypt(text: str, n: int, e: int) -> list[int]:
    """RSA encrypt a uppercase text → list of ciphertext block integers."""
    digits = digitise(text)
    block = _block_size(n)
    plain = to_blocks(digits, block)
    return [pow(m, e, n) for m in plain]


def decrypt(cipher: list[int], n: int, d: int) -> str:
    """RSA decrypt a list of ciphertext integers → text."""
    block = _block_size(n)
    decoded = [pow(c, d, n) for c in cipher]
    digits = from_blocks(decoded, block)
    return undigitise(digits)


def sign(text: str, key: RSAKey) -> list[int]:
    """Sign with the private exponent (textbook RSA — no hashing).
    The signature is the list of integer blocks produced by m^d mod n."""
    digits = digitise(text)
    block = _block_size(key.n)
    blocks = to_blocks(digits, block)
    return [pow(m, key.d, key.n) for m in blocks]


def verify(text: str, signature: list[int], n: int, e: int) -> bool:
    """Verify: raise each block to the public exponent and check it
    matches the digit-blocks of the claimed text."""
    digits = digitise(text)
    block = _block_size(n)
    expected = to_blocks(digits, block)
    recovered = [pow(s, e, n) for s in signature]
    return recovered == expected


# =====================================================================
# 4.  Exhaustive attack (analog of UNSHIFT for Caesar)
# =====================================================================
#
# For Caesar there are only 26 possible shifts so UNSHIFT enumerates
# them all.  The analog for RSA is: enumerate divisors of n until p is
# found, then derive d.  This is what breaks small-n RSA in practice.
# =====================================================================

def exhaustive_attack(n: int, e: int) -> tuple[int, int, int, int]:
    """Recover (p, q, phi, d) from a small public key (n, e).
    Returns the private exponent d as well so the caller can decrypt."""
    if n % 2 == 0:
        p, q = 2, n // 2
    else:
        p = q = -1
        i = 3
        while i * i <= n:
            if n % i == 0:
                p, q = i, n // i
                break
            i += 2
        if p < 0:
            raise RuntimeError(f"n={n} appears prime — no attack possible.")
    phi = (p - 1) * (q - 1)
    d = modinv(e, phi)
    return p, q, phi, d


# =====================================================================
# 5.  Statistical attack
# =====================================================================
#
# A statistical / frequency attack works against Caesar because each
# plaintext letter maps deterministically to the same ciphertext letter,
# so the frequency histogram is preserved.  For RSA on block-sized
# integers it generally does NOT work: identical plaintext BLOCKS still
# encrypt to identical ciphertext blocks (textbook RSA is deterministic),
# but blocks correspond to several letters at once, so the histogram is
# almost uniform.  We implement the attack and show the negative result.
#
# The attack:
#   1. Encrypt the corpus.
#   2. Compute frequency of each ciphertext block.
#   3. Sort by frequency.
#   4. Map the most-frequent ciphertext block to the most-frequent French
#      bigram " E", "ES", "LE", ... and continue.
# =====================================================================

FRENCH_BIGRAMS_FREQ = [
    "ES", "LE", "EN", "DE", "RE", "NT", "ON", "ER", "TE", "EL",
    "AN", "SE", "ET", "LA", "EM", "IT", "AL", "OU", "ME", "IS",
    "UR", "QU", "ND", "AI", "TI",
]


def statistical_attack(ciphertext: list[int]) -> dict[int, str]:
    """Hypothesise a mapping cipher-block → bigram via frequency order.
    Returns a partial mapping over the top-K most frequent blocks."""
    counts = Counter(ciphertext)
    ranked = [block for block, _ in counts.most_common()]
    return {block: FRENCH_BIGRAMS_FREQ[i] for i, block in enumerate(ranked) if i < len(FRENCH_BIGRAMS_FREQ)}


def histogram_uniformity_score(ciphertext: list[int]) -> float:
    """Returns the ratio of distinct blocks to total blocks.
    Close to 1 → distribution is flat → statistical attack should fail.
    Close to 0 → repeated blocks → statistical attack has signal."""
    if not ciphertext:
        return 0.0
    return len(set(ciphertext)) / len(ciphertext)


# =====================================================================
# 6.  Demos and benchmark
# =====================================================================

def demo_reference_example() -> None:
    """Reproduces the small-numbers example from TPRSA.doc."""
    print("=" * 66)
    print("DEMO 1 — Reproduce the TPRSA.doc example")
    print("=" * 66)

    p, q = 103, 113
    n = p * q
    phi = (p - 1) * (q - 1)
    b = 19    # public exponent (called 'b' in the doc)
    a = modinv(b, phi)   # private exponent (called 'a' in the doc)
    print(f"p = {p}, q = {q}")
    print(f"n = p*q = {n}")
    print(f"phi(n) = (p-1)(q-1) = {phi}")
    print(f"public exponent  b = {b}")
    print(f"private exponent a = {a}    (a*b mod phi = {(a*b) % phi})")

    # The doc encrypts x=93 → y=3808
    x = 93
    y = pow(x, b, n)
    back = pow(y, a, n)
    print(f"\nEncrypt {x}:  y = {x}^{b} mod {n} = {y}")
    print(f"Decrypt {y}:  x = {y}^{a} mod {n} = {back}")
    assert back == x, "round-trip failed"

    # Reproduce CRYPTOLOGIE encoding using the doc's A=00..Z=25 alphabet.
    word = "CRYPTOLOGIE"
    digits = digitise(word)
    print(f"\nText           : {word!r}")
    print(f"Digit string   : {digits}")
    print(f"4-digit blocks : {to_blocks(digits, 4)}")


def demo_round_trip() -> None:
    print("\n" + "=" * 66)
    print("DEMO 2 — Encrypt + sign + verify a chosen text")
    print("=" * 66)

    rng = random.Random(2026)
    key = generate_key(10**3, 10**4, rng=rng)
    print(f"Generated key: p={key.p}, q={key.q}, n={key.n}, e={key.e}, d={key.d}")
    print(f"Block size for n={key.n}: {_block_size(key.n)} digits")

    text = "LA CRYPTOGRAPHIE A CLE PUBLIQUE EST FONDAMENTALE"
    print(f"\nPlaintext : {text!r}")

    cipher = encrypt(text, key.n, key.e)
    print(f"Cipher    : {cipher[:6]}... ({len(cipher)} blocks)")

    plain = decrypt(cipher, key.n, key.d)
    print(f"Decrypted : {plain!r}")
    assert plain.rstrip() == text, "decrypt mismatch"

    sig = sign(text, key)
    ok = verify(text, sig, key.n, key.e)
    print(f"\nSignature : {sig[:4]}... ({len(sig)} blocks)")
    print(f"Verify on original text     : {ok}")

    tampered = text + " X"
    ok2 = verify(tampered, sig, key.n, key.e)
    print(f"Verify on tampered text     : {ok2}")


def demo_exhaustive_attack() -> None:
    print("\n" + "=" * 66)
    print("DEMO 3 — Exhaustive attack (factor n then derive d)")
    print("=" * 66)

    rng = random.Random(42)
    key = generate_key(10**3, 10**4, rng=rng)
    print(f"Target public key: (n={key.n}, e={key.e})")
    print(f"  (kept private:  p={key.p}, q={key.q}, d={key.d})")

    t0 = time.perf_counter()
    p, q, phi, d = exhaustive_attack(key.n, key.e)
    dt = time.perf_counter() - t0
    print(f"\nRecovered in {dt*1000:.2f} ms:")
    print(f"  p   = {p}")
    print(f"  q   = {q}")
    print(f"  phi = {phi}")
    print(f"  d   = {d}")
    assert d == key.d
    print("  ✓ private exponent matches.")

    # Demonstrate decryption with the recovered key.
    cipher = encrypt("ATTAQUE REUSSIE", key.n, key.e)
    recovered = decrypt(cipher, key.n, d)
    print(f"\nDecrypt with recovered d: {recovered!r}")


def demo_statistical_attack() -> None:
    print("\n" + "=" * 66)
    print("DEMO 4 — Statistical attack on RSA")
    print("=" * 66)

    rng = random.Random(7)
    key = generate_key(10**3, 10**4, rng=rng)

    # A long corpus so frequency analysis has any chance at all.
    corpus = ("LA REPUBLIQUE FRANCAISE EST UNE NATION DEMOCRATIQUE "
              "ET LE PEUPLE EST LE VRAI SOUVERAIN DE LA NATION "
              "LE GOUVERNEMENT EST FORME DE PERSONNES ELUES "
              "PAR LE PEUPLE ET POUR LE PEUPLE ") * 20

    cipher = encrypt(corpus, key.n, key.e)
    score = histogram_uniformity_score(cipher)
    print(f"Cipher : {len(cipher)} blocks, {len(set(cipher))} distinct")
    print(f"Block-distinctness ratio = {score:.3f}")
    print("(close to 1.0 → histogram is essentially flat → statistical")
    print(" attack has no signal to exploit; close to 0.0 → repeated")
    print(" blocks → attack might succeed.)")

    mapping = statistical_attack(cipher)
    print(f"\nTop ciphertext blocks → most-frequent French bigrams:")
    for blk, bigram in list(mapping.items())[:6]:
        print(f"   {blk:>10}  → {bigram!r}")

    print("\nConclusion: on textbook RSA with 4-digit blocks (2 letters per")
    print("block), the per-block frequency carries some signal, but recovering")
    print("the key from it is far harder than for Caesar — the attack works")
    print("against Caesar precisely because each *letter* is a key-space")
    print("element of size 26.  For RSA each block independently lives in")
    print("[0, n), so brute force on the *cipher* is hopeless; the real")
    print("attack is factoring n (Demo 3).")


def demo_timing_comparison() -> None:
    print("\n" + "=" * 66)
    print("DEMO 5 — Timing comparison: keygen / encrypt / break")
    print("=" * 66)
    print(f"{'prime range':>16} | {'n digits':>10} | "
          f"{'keygen (ms)':>12} | {'encrypt (ms)':>13} | "
          f"{'break (ms)':>11}")
    print("-" * 78)

    rng = random.Random(0)
    text = "LE SECRET EST DANS LA BOITE NOIRE QUI EST CACHEE DANS LE COFFRE"

    for low, high in [(10**2, 10**3),
                      (10**3, 10**4),
                      (10**4, 10**5),
                      (10**5, 10**6)]:
        t0 = time.perf_counter()
        key = generate_key(low, high, rng=rng)
        t_keygen = (time.perf_counter() - t0) * 1000

        t0 = time.perf_counter()
        cipher = encrypt(text, key.n, key.e)
        t_encrypt = (time.perf_counter() - t0) * 1000

        t0 = time.perf_counter()
        exhaustive_attack(key.n, key.e)
        t_break = (time.perf_counter() - t0) * 1000

        digits_n = len(str(key.n))
        print(f"[{low:>6}, {high:>6}] | {digits_n:>10} | "
              f"{t_keygen:>12.2f} | {t_encrypt:>13.2f} | "
              f"{t_break:>11.2f}")

    print("\nObservation: keygen and encryption scale ~ polynomially with")
    print("the number of digits of n (square-and-multiply is O(log e · log²n)).")
    print("The exhaustive attack scales ~ proportional to √n (trial division)")
    print("which explodes far faster — this is the security argument for RSA.")


if __name__ == "__main__":
    demo_reference_example()
    demo_round_trip()
    demo_exhaustive_attack()
    demo_statistical_attack()
    demo_timing_comparison()
