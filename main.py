# ---------------- THIS IS AN ASSIGNMENT PROJECT ----------------
# Student ID: [REDACTED]
# Name: MIKHAEL SETYA HERLAMBANG
# Assignment: Homework 4
# Copyright (c) 2026 Mikhael. All rights reserved.

import sys
from sdes import encrypt, decrypt, generate_subkeys, str_to_bits, bits_to_str

DIVIDER     = "=" * 52
THIN_DIV    = "-" * 52


# ─────────────────────────────────────────
#  INPUT VALIDATION
# ─────────────────────────────────────────

def validate_bits(s, expected_len, label):
    """Return (bits_list, None) or (None, error_message)."""
    s = s.strip()
    if not all(c in '01' for c in s):
        return None, f"{label} must contain only 0s and 1s."
    if len(s) != expected_len:
        return None, f"{label} must be exactly {expected_len} bits (got {len(s)})."
    return str_to_bits(s), None


# ─────────────────────────────────────────
#  DISPLAY HELPERS
# ─────────────────────────────────────────

def print_header():
    print()
    print(DIVIDER)
    print("   S-DES  —  Simplified Data Encryption Standard")
    print("   Schaefer (1996), Cryptologia Vol. XX No. 1")
    print(DIVIDER)

def print_menu():
    print()
    print("  [1] Encrypt")
    print("  [2] Decrypt")
    print("  [3] Show subkeys for a key")
    print("  [4] Run verification test")
    print("  [5] Verbose encrypt")
    print("  [6] Verbose decrypt")
    print("  [0] Exit")
    print()

def prompt_key():
    raw = input("  Enter 10-bit key          : ").strip()
    bits, err = validate_bits(raw, 10, "Key")
    if err:
        print(f"  ERROR: {err}")
        return None
    return bits

def prompt_block(label, length):
    raw = input(f"  Enter {length}-bit {label:<12}: ").strip()
    bits, err = validate_bits(raw, length, label.capitalize())
    if err:
        print(f"  ERROR: {err}")
        return None
    return bits


# ─────────────────────────────────────────
#  MENU ACTIONS
# ─────────────────────────────────────────

def do_encrypt(verbose=False):
    print()
    pt = prompt_block("plaintext",  8)
    if pt is None: return
    key = prompt_key()
    if key is None: return

    print(THIN_DIV)
    if verbose:
        print("  Steps:")
        ct = encrypt(pt, key, verbose=True)
    else:
        ct = encrypt(pt, key)
    print(THIN_DIV)
    print(f"  Plaintext  : {bits_to_str(pt)}")
    print(f"  Key        : {bits_to_str(key)}")
    print(f"  Ciphertext : {bits_to_str(ct)}")
    print(THIN_DIV)


def do_decrypt(verbose=False):
    print()
    ct = prompt_block("ciphertext", 8)
    if ct is None: return
    key = prompt_key()
    if key is None: return

    print(THIN_DIV)
    if verbose:
        print("  Steps:")
        pt = decrypt(ct, key, verbose=True)
    else:
        pt = decrypt(ct, key)
    print(THIN_DIV)
    print(f"  Ciphertext : {bits_to_str(ct)}")
    print(f"  Key        : {bits_to_str(key)}")
    print(f"  Plaintext  : {bits_to_str(pt)}")
    print(THIN_DIV)


def do_show_subkeys():
    print()
    key = prompt_key()
    if key is None: return
    k1, k2 = generate_subkeys(key)
    print(THIN_DIV)
    print(f"  Key : {bits_to_str(key)}")
    print(f"  K1  : {bits_to_str(k1)}")
    print(f"  K2  : {bits_to_str(k2)}")
    print(THIN_DIV)


def do_verification_test():
    """
    Verification Test Case from Material:
      Key        : 0111111101
      Ciphertext : 10100010
      Midway     : 00010011  (after Theta during decryption)
      Plaintext  : 11101010
    """
    print()
    print(THIN_DIV)
    print("  Verification Test (from assignment spec)")
    print(THIN_DIV)

    key_str = "0111111101"
    ct_str  = "10100010"
    expected_midway   = "00010011"
    expected_pt       = "11101010"

    key = str_to_bits(key_str)
    ct  = str_to_bits(ct_str)

    print(f"  Key        : {key_str}")
    print(f"  Ciphertext : {ct_str}")
    print()

    # Run with verbose to capture midway; we re-implement the trace inline
    from sdes import permute, pi_t, theta, generate_subkeys, IP, IP_INV

    k1, k2 = generate_subkeys(key)
    step = permute(ct, IP)
    step = pi_t(step, k2)
    midway = theta(step)
    step = pi_t(midway, k1)
    pt = permute(step, IP_INV)

    midway_str = bits_to_str(midway)
    pt_str     = bits_to_str(pt)

    midway_ok = midway_str == expected_midway
    pt_ok     = pt_str     == expected_pt

    print(f"  After Theta (midway) : {midway_str}  {'PASS' if midway_ok else 'FAIL  (expected ' + expected_midway + ')'}")
    print(f"  Final plaintext      : {pt_str}  {'PASS' if pt_ok else 'FAIL  (expected ' + expected_pt + ')'}")
    print(THIN_DIV)

    if midway_ok and pt_ok:
        print("  ALL CHECKS PASSED")
    else:
        print("  ONE OR MORE CHECKS FAILED")
    print(THIN_DIV)


# ─────────────────────────────────────────
#  CLI (non-interactive) MODE
# ─────────────────────────────────────────

def cli_mode(args):
    flag = args[1]

    if flag == "--test":
        do_verification_test()
        return

    if flag in ("--encrypt", "--decrypt") and len(args) == 4:
        data_str = args[2]
        key_str  = args[3]

        data_bits, err = validate_bits(data_str, 8, "Data")
        if err:
            print(f"ERROR: {err}"); sys.exit(1)

        key_bits, err = validate_bits(key_str, 10, "Key")
        if err:
            print(f"ERROR: {err}"); sys.exit(1)

        if flag == "--encrypt":
            result = encrypt(data_bits, key_bits)
            print(f"Plaintext  : {bits_to_str(data_bits)}")
            print(f"Key        : {bits_to_str(key_bits)}")
            print(f"Ciphertext : {bits_to_str(result)}")
        else:
            result = decrypt(data_bits, key_bits)
            print(f"Ciphertext : {bits_to_str(data_bits)}")
            print(f"Key        : {bits_to_str(key_bits)}")
            print(f"Plaintext  : {bits_to_str(result)}")
        return

    print("Usage:")
    print("  python main.py")
    print("  python main.py --test")
    print("  python main.py --encrypt <8-bit-plaintext>  <10-bit-key>")
    print("  python main.py --decrypt <8-bit-ciphertext> <10-bit-key>")
    sys.exit(1)


# ─────────────────────────────────────────
#  INTERACTIVE MENU LOOP
# ─────────────────────────────────────────

def menu():
    print_header()
    while True:
        print_menu()
        choice = input("  Choice: ").strip()
        if choice == "1":
            do_encrypt()
        elif choice == "2":
            do_decrypt()
        elif choice == "3":
            do_show_subkeys()
        elif choice == "4":
            do_verification_test()
        elif choice == "5":
            do_encrypt(verbose=True)
        elif choice == "6":
            do_decrypt(verbose=True)
        elif choice == "0":
            print("\n  Goodbye.\n")
            break
        else:
            print("  Invalid choice. Please enter 0-6.")


# ─────────────────────────────────────────
#  ENTRY POINT
# ─────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) > 1:
        cli_mode(sys.argv)
    else:
        menu()
