#!/usr/bin/env python3
"""
GGM PRF (fixed-parameter version)
---------------------------------
- Key size:    128 bits (16 bytes) exactly
- Output size: 128 bits (16 bytes) exactly
- Domain:      bitstrings (you can pass str of '0'/'1')
"""

from prg import prg_double

KEY_LEN = 16  # 128-bit key and output
OUT_LEN = 16

def ensure_bits(x) -> str:
    if isinstance(x, str):
        if not set(x) <= {"0","1"}:
            raise ValueError("bit string must contain only '0'/'1'")
        return x
    raise TypeError("x must be str of bits, bytes, or int")

# ---- Fixed-parameter GGM PRF: F_k(x) -> 16 bytes ----
def prf(key: bytes, x) -> bytes:
    if not isinstance(key, (bytes, bytearray)) or len(key) != KEY_LEN:
        raise ValueError(f"key must be exactly {KEY_LEN} bytes (128 bits)")
    seed = bytes(key)
    path = ensure_bits(x)

    for i, bit in enumerate(path):
        lr = prg_double(seed)           # 32 bytes: left||right
        seed = lr[:OUT_LEN] if bit == "0" else lr[OUT_LEN:]

    # Fixed output length: 16 bytes
    return seed  # 128-bit PRF output

def _demo(bits: str) -> None:
    key = bytes.fromhex("00112233445566778899aabbccddeeff")

    print(f"key    = {key.hex()}")
    print(f"x      = {bits}  (len={len(bits)} bits)")

    y = prf(key, bits)

    print(f"F_k(x) = {y.hex()}  ({len(y)} bytes)")


if __name__ == "__main__":
    print("Demo 1:")
    _demo("0101")
    
