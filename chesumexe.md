# Flare-On 11 (2024) — Challenge · `checksum`

*A technical reverse-engineering write-up: navigating a Go binary, reconstructing a repeating-key XOR validator, and inverting it to recover the flag.*

---

## Abstract

The second challenge of Flare-On 11, `checksum.exe`, is a statically-linked **Go** executable that gates its flag behind a self-check routine. The program asks the user to supply a *checksum*; internally it transforms the candidate string with a **position-dependent XOR keystream**, Base64-encodes the result, and compares it against a hard-coded constant. Because XOR is involutive and the key is embedded in the binary as plaintext, the check is trivially reversible. This write-up reconstructs the validation algorithm from Ghidra's decompilation, formalizes it, recovers the key, inverts the transform in Python to obtain the required checksum, and finally triggers the payload that drops the flag image.

**Flag:** `th3_***********g@flare-on.com`

---

## 1. Challenge Overview

| Property | Value |
|---|---|
| Challenge | Flare-On 11 (2024) — #2 |
| Binary | `checksum.exe` |
| Language / toolchain | Go (statically linked, PE/x64) |
| Category | Reversing · light crypto (repeating-key XOR) |
| Primary tool | Ghidra |
| Solve tooling | Python 3, PowerShell |

The binary presents a small interactive console (a few arithmetic prompts) and eventually stops at a `Checksum:` prompt. Reaching the flag requires producing the one input the program will accept at that prompt.

---

## 2. Analysis Environment

- **Static analysis:** Ghidra (decompiler + symbol tree + Listing view).
- **Dynamic analysis / execution:** Windows 10, launched from **PowerShell** so the console persists after the program exits (a `.\checksum.exe` double-click would close instantly on completion).
- **Solve script:** Python 3 standard library only (`base64`).

---

## 3. Static Analysis: Navigating the Go Runtime

Go binaries are notoriously hostile to first-pass triage. They are **statically linked and heavily bloated** — the runtime, garbage collector, scheduler, and standard library are all compiled in. Loading `checksum.exe` into Ghidra surfaced **8,350+ defined strings** and a large forest of runtime symbols.

A naive string search or a hunt for a classic `main()` drowns in noise. Symbols such as `aeshashbody` and `runtime.strhash` look enticing but are **standard Go runtime internals**, not challenge logic.

> **Triage heuristic for Go:** the author's own code lives under the `main.` namespace. Filtering the symbol tree for `main.` cuts through the runtime noise and isolates the challenge-specific functions.

---

## 4. Locating the Validation Routine

Filtering to `main.` led directly to:

```
main::main.a(string checksum)
```

Its decompilation contains the entire verification loop — the transform, the encode, and the equality check.

> 📸 **Figure 2.** *Ghidra decompilation of `main::main.a`, highlighting the loop, the embedded Base64 constant, and the `memequal` comparison.*

A lightly cleaned excerpt of the decompiled body:

```c
len  = checksum.len;
buf  = runtime.makeslice(uint8, len, len);   // output buffer, same length as input

y = 0;
while (true) {
    if (len <= y) {                          // all input bytes consumed
        enc = base64.EncodeToString(buf);    // std Base64 of the XORed buffer
        if (enc.len == 0x58) {               // 0x58 == 88 chars
            ok = runtime.memequal(
                     enc.str,
                     "cQoFRQErX1YAVw1zVQdFUSxfAQNRBXUNAxBSe15QCVRVJ1pQ"
                     "Ewd/WFBUAlElCFBFUnlaB1ULByRdBEFdfVtWVA==",
                     0x58);
        }
        // ...
    }

    x = y + (y / 0xb + (y >> 0x3f)) * -0xb;   // compiler-lowered  x = y % 11
    if (10 < x) break;                        // dead branch (x in [0,10] by construction)
    buf[y] = *(byte *)(input + y) ^ (&DAT_004c8035)[x];   // XOR with keystream
    y = y + 1;
}
```

---

## 5. Algorithm Reconstruction

The routine reduces to three stages.

### 5.1 The modulo idiom

The expression

```
x = y + (y / 0xb + (y >> 0x3f)) * -0xb
```

is the compiler's lowering of `x = y % 11`. Here `0xb == 11`; `(y >> 0x3f)` is an arithmetic shift right by 63 bits on a signed 64-bit value, i.e. a **sign-correction term** that is `0` for the non-negative loop index. The whole expression therefore computes

$$x = y - 11\left\lfloor \tfrac{y}{11} \right\rfloor = y \bmod 11$$

so `x` cycles through `0..10`. (The subsequent `if (10 < x) break;` is consequently a dead branch — `x` can never exceed 10 by construction, a useful sanity anchor for the reversing.)

### 5.2 The keystream XOR

Each input byte is XORed against a byte drawn from a fixed 11-byte table at `DAT_004c8035`, indexed by `y mod 11`:

$$\text{buf}[i] = \text{input}[i] \oplus K[i \bmod 11]$$

This is a classic **repeating-key (Vigenère-style) XOR** over bytes, with period 11.

### 5.3 Encode and compare

The transformed buffer is Base64-encoded (standard alphabet) and compared byte-for-byte against the 88-character (`0x58`) constant using `memequal`.

### 5.4 Data flow

The forward validation and the corresponding inversion path are summarized below.

![checksum.exe validation and inversion data-flow diagram](checksum_algorithm_diagram.png)

*Figure 3. Left-to-right: the binary's forward validation (top lane) and our inversion (bottom lane). The shared keystream `K = "FlareOn2024"` (11 bytes at `DAT_004c8035`) drives both XOR stages; because XOR is involutive, decoding the target and re-applying `K` recovers the exact input the program demands.*

---

## 6. Key Recovery

Navigating to `DAT_004c8035` in the Listing view exposes the 11 keystream bytes:

```
46 6C 61 72 65 4F 6E 32 30 32 34   ->   "FlareOn2024"
```

The key is exactly **11 bytes long**, which independently confirms the `mod 11` interpretation of the index arithmetic — the keystream period and the modulus are the same number.

---

## 7. Cryptanalysis & Inversion

The transform is `C = P ⊕ K`. XOR is **involutive**:

$$P \oplus K = C \;\Longleftrightarrow\; C \oplus K = P$$

So recovering the required input `P` needs no brute force at all. We:

1. Base64-**decode** the hard-coded target constant into raw bytes `C`;
2. XOR those bytes against the **repeating** key `"FlareOn2024"`;
3. read off the plaintext `P` — the checksum string the program expects.

```python
import base64

# Hard-coded target constant extracted from main.a
target_b64 = (
    "cQoFRQErX1YAVw1zVQdFUSxfAQNRBXUNAxBSe15QCVRVJ1pQ"
    "Ewd/WFBUAlElCFBFUnlaB1ULByRdBEFdfVtWVA=="
)

decoded = base64.b64decode(target_b64)   # ciphertext bytes C
key     = b"FlareOn2024"                 # 11-byte repeating keystream

plaintext = bytes(
    b ^ key[i % len(key)] for i, b in enumerate(decoded)
)

print(plaintext.decode())
```

The output is a **64-character hexadecimal string** (i.e. the ASCII representation of a 32-byte digest — SHA-256-shaped):

```
7fd7dd1d0e959f74c133c13abb740b9faa61ab06bd0ecd177645e93b1e3825dd
```

---

## 8. Triggering the Payload

A common trap here is to submit the hex string *as the flag*. It is not the flag — it is the **checksum the program will accept**. Running the binary from PowerShell and pasting the string at the `Checksum:` prompt:

```powershell
PS C:\...\checksum> .\checksum.exe
...
Checksum: 7fd7dd1d0e959f74c133c13abb740b9faa61ab06bd0ecd177645e93b1e3825dd
!!Noice
```

On a correct checksum the program prints `!!Noice`, then silently decrypts and **drops an image** into the local application-data directory. Retrieving it:

```
%localappdata%\REAL_FLAREON_FLAG.JPG
```

Opening the image reveals the flag.

---

## 9. Result

**Flag:** `th3_************@flare-on.com`

### Key takeaways

- **Cut Go noise with the `main.` namespace.** Runtime symbols (`aeshashbody`, `runtime.strhash`, …) are distractions; challenge logic is under `main.`.
- **Recognize compiler idioms.** `y + (y/0xb + (y>>0x3f))*-0xb` is just `y % 11`; spotting these lowerings speeds up decompiler reading enormously.
- **Embedded plaintext keys make "crypto" trivial.** A repeating-key XOR whose key ships in the binary is invertible in a handful of lines — no keyspace search required.
- **Distinguish the *gate* from the *prize*.** The recovered value was an input the program consumes, not the flag; the flag was delivered out-of-band as a dropped file.

---

## Appendix  — Full solve script

```python
#!/usr/bin/env python3
"""Flare-On 11 / Challenge 2 (checksum) — recover the required checksum string."""
import base64

TARGET_B64 = (
    "cQoFRQErX1YAVw1zVQdFUSxfAQNRBXUNAxBSe15QCVRVJ1pQ"
    "Ewd/WFBUAlElCFBFUnlaB1ULByRdBEFdfVtWVA=="
)
KEY = b"FlareOn2024"   # 11 bytes @ DAT_004c8035


def solve(target_b64: str, key: bytes) -> str:
    ct = base64.b64decode(target_b64)
    pt = bytes(b ^ key[i % len(key)] for i, b in enumerate(ct))
    return pt.decode()


if __name__ == "__main__":
    checksum = solve(TARGET_B64, KEY)
    print("[+] Required checksum:")
    print("    " + checksum)
    # Paste this at the binary's `Checksum:` prompt, then read
    #   %localappdata%\REAL_FLAREON_FLAG.JPG
```


<img width="2816" height="1536" alt="Gemini_Generated_Image_137cf137cf137cf1" src="https://github.com/user-attachments/assets/83f480d3-c783-4032-936d-b6ae15d78f21" />
