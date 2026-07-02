# 🔐 RSA Cryptosystem — Implementation, Attacks & Timing Comparison

A complete Python implementation of the RSA public-key cryptosystem covering key generation, encryption, decryption, digital signatures, and two attack methods — with experimental timing comparisons.

Built as part of a university cryptography lab (TP N°2 — Sécurité Informatique, M1 IL — USTHB).

---

## ✨ Features

- 🔑 **RSA Key Generation** — random prime selection, Euler's totient, extended Euclidean algorithm
- 📦 **Block digitisation** — text → 2-digit codes (A=00...Z=25, space=26) → numeric blocks
- 🔒 **Encryption & Decryption** — fast modular exponentiation (`pow(m, e, n)`)
- ✍️ **Digital Signature & Verification** — sign with private key, verify with public key
- 💥 **Exhaustive attack** — trial division to factor n, then derive d — works on small n in milliseconds
- 📊 **Statistical attack** — frequency analysis on ciphertext blocks (shows RSA resists it unlike Caesar)
- ⏱️ **Timing benchmark** — compares keygen / encrypt / break across 4 prime size ranges

---

## 🛠️ Tech Stack

| | |
|---|---|
| Language | Python 3.10+ |
| Libraries | `math`, `random`, `time`, `collections`, `dataclasses` |
| Dependencies | **None** — pure standard library |

---

## 📁 Project Structure

```
rsa-cryptosystem/
└── main.py    ← all implementation + 5 demos in one file
```

---

## 🚀 How to Run

No installation needed — pure Python standard library.

```bash
python main.py
```

This runs all 5 demos sequentially:

| Demo | Description |
|---|---|
| Demo 1 | Reproduces the reference example (p=103, q=113, b=19) |
| Demo 2 | Full encrypt → sign → verify pipeline |
| Demo 3 | Exhaustive attack — recovers private key from public key |
| Demo 4 | Statistical attack — shows RSA resists frequency analysis |
| Demo 5 | Timing benchmark across 4 prime size ranges |

---

## 📊 Sample Output

```
DEMO 1 — Reproduce the TPRSA.doc example
p = 103, q = 113
n = p*q = 11639, phi(n) = 11424
public exponent b = 19, private exponent a = 9019
Encrypt 93: y = 93^19 mod 11639 = 3808
Decrypt 3808: x = 3808^9019 mod 11639 = 93

DEMO 5 — Timing comparison
prime range  | n digits | keygen (ms) | encrypt (ms) | break (ms)
[ 100, 1000] |    6     |    0.02     |     0.06     |    0.04
[1000,10000] |    7     |    0.06     |     0.06     |    0.08
[10k, 100k]  |   10     |    0.04     |     0.16     |    6.59
[100k,  1M]  |   11     |    0.07     |     0.12     |   11.46
```

---

## 🔑 Key Concepts

**Why RSA is secure:** Encryption is O(log e · log² n) using square-and-multiply. The exhaustive attack (trial division) is O(√n) — it explodes exponentially faster than encryption as n grows. This asymmetry is the security foundation of RSA.

**Why statistical attacks fail on RSA:** Unlike Caesar cipher (26 possible keys, frequency is preserved), each RSA block lives in [0, n) — the enormous key space eliminates any statistical signal. The block-distinctness ratio approaches 1.0, meaning the histogram is essentially flat.

---

## 🎬 Preview

> Demo video coming soon

---

## 👩‍💻 Author

Made with ☕ as part of a university cryptography & security course.

**Sarah** — [@Sarahsser](https://github.com/Sarahsser)
