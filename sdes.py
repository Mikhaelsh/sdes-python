# Student ID: [Your ID]
# Name: [Your Full Name]
# Assignment: [e.g., Assignment 3-1]
# Copyright (c) 2026 [Your Name]. All rights reserved.

"""
S-DES (Simplified Data Encryption Standard) Implementation
Reference: Edward F. Schaefer, "A Simplified Data Encryption Standard Algorithm",
           Cryptologia, January 1996, Volume XX, Number 1.

All parameters strictly follow the paper's 0-indexed specification.
"""

# ─────────────────────────────────────────
#  TABLE DEFINITIONS  (0-indexed, per paper)
# ─────────────────────────────────────────

# Key schedule permutations
P10 = (2, 4, 1, 6, 3, 9, 0, 8, 7, 5)
P8  = (5, 2, 6, 3, 7, 4, 9, 8)

# Block permutations
IP     = (1, 5, 2, 0, 3, 7, 4, 6)
IP_INV = (3, 0, 2, 4, 6, 1, 7, 5)
P4     = (1, 3, 2, 0)

# Expansion Permutation: expands right 4 bits (n4..n7) to 8 bits
# Diagram from paper (page 80):
#   row1: n7 | n4  n5 | n6   -> indices within right half: 3,0,1,2
#   row2: n5 | n6  n7 | n4   -> indices within right half: 1,2,3,0
# Verified against test vector: EP = (3,0,1,2,1,2,3,0)
EP = (3, 0, 1, 2, 1, 2, 3, 0)

# S-Boxes (rows 0-3, cols 0-3)
S0 = [
    [1, 0, 3, 2],
    [3, 2, 1, 0],
    [0, 2, 1, 3],
    [3, 1, 3, 2],
]

S1 = [
    [0, 1, 2, 3],
    [2, 0, 1, 3],
    [3, 0, 1, 0],
    [2, 1, 0, 3],
]


# ─────────────────────────────────────────
#  UTILITY HELPERS
# ─────────────────────────────────────────

def permute(bits, table):
    """Apply a permutation table to a bit list (0-indexed)."""
    return [bits[i] for i in table]

def left_shift(bits, n):
    """Circular left-shift a bit list by n positions."""
    return bits[n:] + bits[:n]

def xor(a, b):
    """Bit-by-bit XOR of two equal-length bit lists."""
    return [x ^ y for x, y in zip(a, b)]

def bits_to_int(bits):
    result = 0
    for b in bits:
        result = (result << 1) | b
    return result

def int_to_bits(value, width):
    return [(value >> (width - 1 - i)) & 1 for i in range(width)]

def bits_to_str(bits):
    return ''.join(map(str, bits))

def str_to_bits(s):
    return [int(c) for c in s]


# ─────────────────────────────────────────
#  KEY SCHEDULE
# ─────────────────────────────────────────

def generate_subkeys(key_bits):
    """
    Generate subkeys K1 and K2 from a 10-bit key.
    Per paper Section 2:
      1. Apply P10
      2. Split into two 5-bit halves, left-shift each by 1 -> K1 via P8
      3. Left-shift each half by 2 more                    -> K2 via P8
    """
    after_p10 = permute(key_bits, P10)

    left  = after_p10[:5]
    right = after_p10[5:]

    # Shift 1 -> K1
    left  = left_shift(left,  1)
    right = left_shift(right, 1)
    k1 = permute(left + right, P8)

    # Shift 2 more -> K2
    left  = left_shift(left,  2)
    right = left_shift(right, 2)
    k2 = permute(left + right, P8)

    return k1, k2


# ─────────────────────────────────────────
#  S-BOX LOOKUP
# ─────────────────────────────────────────

def sbox_lookup(box, outer_bits, inner_bits):
    """
    Look up an S-box entry.
    row = outer_bits as 2-bit integer, col = inner_bits as 2-bit integer.
    Returns a 2-bit list.
    """
    row = bits_to_int(outer_bits)
    col = bits_to_int(inner_bits)
    return int_to_bits(box[row][col], 2)


# ─────────────────────────────────────────
#  F-FUNCTION  (map T in the paper)
# ─────────────────────────────────────────

def f_map(right_4, subkey):
    """
    Map T_i from paper Section 3.
    1. Expand right 4 bits via EP -> 8 bits
    2. XOR with subkey -> 8 bits  (p0,0..p1,3)
    3. S0 lookup on left half, S1 lookup on right half
    4. Concatenate -> 4 bits, apply P4 -> 4 bits
    """
    expanded = permute(right_4, EP)
    xored    = xor(expanded, subkey)

    p0 = xored[:4]   # left  half  -> fed into S0
    p1 = xored[4:]   # right half  -> fed into S1

    # S0: row=(p0,0 p0,3), col=(p0,1 p0,2)
    s0_out = sbox_lookup(S0, [p0[0], p0[3]], [p0[1], p0[2]])
    # S1: row=(p1,0 p1,3), col=(p1,1 p1,2)
    s1_out = sbox_lookup(S1, [p1[0], p1[3]], [p1[1], p1[2]])

    return permute(s0_out + s1_out, P4)


# ─────────────────────────────────────────
#  FEISTEL ROUND  (Pi_T)
# ─────────────────────────────────────────

def pi_t(block_8, subkey):
    """
    Pi_T(X, X') = (X XOR T(X'), X')
    X  = left  4 bits
    X' = right 4 bits
    """
    left  = block_8[:4]
    right = block_8[4:]
    return xor(left, f_map(right, subkey)) + right


# ─────────────────────────────────────────
#  SWITCH MAP THETA
# ─────────────────────────────────────────

def theta(block_8):
    """Swap the first 4 bits with the last 4 bits."""
    return block_8[4:] + block_8[:4]


# ─────────────────────────────────────────
#  ENCRYPT / DECRYPT
# ─────────────────────────────────────────

def encrypt(plaintext_bits, key_bits, verbose=False):
    """
    Encrypt an 8-bit plaintext with a 10-bit key.
    Composition: IP^-1 o Pi_T2 o Theta o Pi_T1 o IP
    """
    k1, k2 = generate_subkeys(key_bits)

    if verbose:
        print(f"    Key        : {bits_to_str(key_bits)}")
        print(f"    K1         : {bits_to_str(k1)}")
        print(f"    K2         : {bits_to_str(k2)}")

    step = permute(plaintext_bits, IP)
    if verbose: print(f"    After IP   : {bits_to_str(step)}")

    step = pi_t(step, k1)
    if verbose: print(f"    After Pi_T1: {bits_to_str(step)}")

    step = theta(step)
    if verbose: print(f"    After Theta: {bits_to_str(step)}")

    step = pi_t(step, k2)
    if verbose: print(f"    After Pi_T2: {bits_to_str(step)}")

    step = permute(step, IP_INV)
    if verbose: print(f"    After IP^-1: {bits_to_str(step)}")

    return step


def decrypt(ciphertext_bits, key_bits, verbose=False):
    """
    Decrypt an 8-bit ciphertext with a 10-bit key.
    Decryption: IP^-1 o Pi_T1 o Theta o Pi_T2 o IP  (K1/K2 reversed)
    """
    k1, k2 = generate_subkeys(key_bits)

    if verbose:
        print(f"    Key        : {bits_to_str(key_bits)}")
        print(f"    K1         : {bits_to_str(k1)}")
        print(f"    K2         : {bits_to_str(k2)}")

    step = permute(ciphertext_bits, IP)
    if verbose: print(f"    After IP   : {bits_to_str(step)}")

    step = pi_t(step, k2)
    if verbose: print(f"    After Pi_T2: {bits_to_str(step)}")

    step = theta(step)
    if verbose: print(f"    After Theta (midway): {bits_to_str(step)}")

    step = pi_t(step, k1)
    if verbose: print(f"    After Pi_T1: {bits_to_str(step)}")

    step = permute(step, IP_INV)
    if verbose: print(f"    After IP^-1: {bits_to_str(step)}")

    return step
