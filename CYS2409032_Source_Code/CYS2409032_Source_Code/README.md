# CYS201 — Grain-128AEADv2 Secure Storage System

## Project Structure

```text
CYS201_Grain_Project/
├── main.py                        ← Entry point for GUI and verification vectors
├── tc5_bit_level_test.py           ← Manual bit-level test for TC5 error propagation
├── requirements.txt               ← Required Python dependency
├── README.md                      ← Project structure and running instructions
│
├── core/
│   ├── __init__.py
│   ├── bit_utils.py               ← LSB-first bit conversion and random generation
│   ├── validators.py              ← Key, IV, and hex input validation
│   └── grain128aeadv2.py          ← Grain-128AEADv2 confidentiality implementation
│
├── key_management/
│   ├── __init__.py
│   └── key_wrap.py                ← PBKDF2-HMAC-SHA256 and AES-128-CCM key wrapping
│
├── file_io/
│   ├── __init__.py
│   └── file_handler.py            ← .enc and .dec file reading and writing
│
├── gui/
│   ├── __init__.py
│   └── app.py                     ← Tkinter graphical user interface
│
└── tests/
    ├── __init__.py
    └── test_vectors.py            ← Verification vectors for implementation output
```

## Setup

Install the required dependency:

```bash
pip install -r requirements.txt
```

## Running

Launch the graphical user interface:

```bash
python main.py
```

Print the verification outputs for the implementation table:

```bash
python main.py --test
```

Run the manual bit-level error propagation test for TC5:

```bash
python tc5_bit_level_test.py
```

This TC5 script is used to test bit-level ciphertext errors that are difficult to demonstrate directly through the GUI. It asks the user to enter a 128-bit key, a 96-bit IV, and a plaintext. It then encrypts the plaintext and tests:

```text
1. one-bit flip in the ciphertext
2. one-bit insertion in the ciphertext bit sequence
3. one-bit deletion in the ciphertext bit sequence
```

The assignment test cases are mainly demonstrated manually through the GUI with screenshots, expected behaviour, and observed results in the report. The `tc5_bit_level_test.py` file is included only to support the strict bit-level verification required for TC5.

## Algorithm Summary

| Component             | Detail                                                          |
| --------------------- | --------------------------------------------------------------- |
| Cipher                | Grain-128AEADv2 confidentiality component only                  |
| Key size              | 128 bits, 16 bytes                                              |
| IV / Nonce size       | 96 bits, 12 bytes                                               |
| Bit ordering          | LSB-first per byte for Grain-128AEADv2                          |
| Initialisation rounds | 512 rounds                                                      |
| Keystream generation  | Every even pre-output bit: z_i = y_{512+2i}                     |
| Encryption            | c_i = m_i XOR z_i                                               |
| Decryption            | m_i = c_i XOR z_i                                               |
| Key derivation        | PBKDF2-HMAC-SHA256, 600,000 iterations                          |
| Key wrapping          | AES-128-CCM with 16-byte authentication tag                     |
| .enc format           | IV, 12 bytes, followed by ciphertext                            |
| .key format           | JSON containing salt, iterations, nonce, mac, and encrypted_key |

## File Formats

### `.enc` file

The encrypted file is stored in binary format:

```text
IV_Grain || Ciphertext
```

The first 12 bytes are the Grain IV. The remaining bytes are the ciphertext.

### `.dec` file

The decrypted file stores the recovered plaintext bytes.

### `.key` file

The wrapped key file is stored as JSON:

```json
{
  "salt": "hex string, 16 bytes",
  "iterations": 600000,
  "nonce": "hex string, 12 bytes",
  "mac": "hex string, 16 bytes",
  "encrypted_key": "hex string, 16 bytes"
}
```

The associated data is required during key unwrapping, but it is not stored inside the `.key` file.

## Main Features

The system supports:

```text
1. Manual 128-bit Grain key input in hex format
2. Cryptographically secure random Grain key generation
3. Manual 96-bit IV input in hex format
4. Random IV generation
5. Text and hex plaintext input
6. File-based plaintext encryption
7. Ciphertext output as IV || Ciphertext
8. Loading and decrypting .enc files
9. Key wrapping using PBKDF2-HMAC-SHA256 and AES-128-CCM
10. Loading and unwrapping .key files with password and associated data
11. Error handling for invalid key length, IV length, hex input, wrong password, wrong AD, and modified .key files
12. Display of NFSR and LFSR states after loading and after 512-round initialisation
13. Manual bit-level TC5 testing for bit-flip, bit-insertion, and bit-deletion errors
```

## Notes for Submission

The source code package should include the project files listed above. Development environment files and cache files are not required for submission, such as:

```text
.idea/
__pycache__/
*.pyc
```
