
---

## Environment

- **Python**: 3.10 or higher (uses built-in type hints; no third-party libraries required)
- **No external dependencies**

---

## How to Run

All commands are run from inside the `src/` directory:

```bash
cd src/
```

### Interactive Menu
```bash
python main.py
```

### Non-Interactive (CLI) Mode

Encrypt:
```bash
python main.py --encrypt <8-bit-plaintext> <10-bit-key>
# Example:
python main.py --encrypt 11101010 0111111101
```

Decrypt:
```bash
python main.py --decrypt <8-bit-ciphertext> <10-bit-key>
# Example:
python main.py --decrypt 10100010 0111111101
```

Run verification test (uses the official test vector from the assignment spec):
```bash
python main.py --test
```

---

## Interactive Menu Options

| Option | Action |
|--------|--------|
| 1 | Encrypt (output only) |
| 2 | Decrypt (output only) |
| 3 | Show K1 and K2 for a given key |
| 4 | Run verification test |
| 5 | Verbose encrypt (shows each step) |
| 6 | Verbose decrypt (shows each step + midway check) |
| 0 | Exit |

---

## Verification Test Vector

| Field | Value |
|-------|-------|
| Key | `0111111101` |
| Ciphertext | `10100010` |
| After Theta (midway) | `00010011` |
| Plaintext | `11101010` |

---

## Algorithm Parameters (0-indexed per paper)

| Parameter | Value |
|-----------|-------|
| P10 | (2,4,1,6,3,9,0,8,7,5) |
| P8  | (5,2,6,3,7,4,9,8) |
| IP  | (1,5,2,0,3,7,4,6) |
| IP⁻¹ | (3,0,2,4,6,1,7,5) |
| P4  | (1,3,2,0) |
| EP  | (3,0,1,2,2,3,0,1) |
| S0  | [[1,0,3,2],[3,2,1,0],[0,2,1,3],[3,1,3,2]] |
| S1  | [[0,1,2,3],[2,0,1,3],[3,0,1,0],[2,1,0,3]] |
