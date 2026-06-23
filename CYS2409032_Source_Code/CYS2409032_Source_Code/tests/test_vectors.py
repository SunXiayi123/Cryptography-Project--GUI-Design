import sys
import os


# test vector file
# this one prints the values for report table
# not for GUI
# run from project root if possible

# fix import path
# so Python can find core and key_management
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


from core.grain128aeadv2 import Grain128AEADv2
from core.bit_utils import hex_to_bytes
from key_management.key_wrap import wrap_key


# Grain test inputs
# these are the three inputs from coursework
# plaintext punctuation also counts
GRAIN_VECTORS = [
    {
        "label": "Vector 1",
        "key_hex": "00000000000000000000000000000000",
        "iv_hex": "000000000000000000000000",
        "plaintext": "This is a top-secret message. Your implementation should be able "
                     "to handle variable length input messages, and the inputs should not "
                     "be hardcoded.",
    },
    {
        "label": "Vector 2",
        "key_hex": "000102030405060708090a0b0c0d0e0f",
        "iv_hex": "000102030405060708090a0b",
        "plaintext": "This is not a top-secret message.",
    },
    {
        "label": "Vector 3",
        "key_hex": "0123456789abcdef123456789abcdef0",
        "iv_hex": "000102030405060708090a0b",
        "plaintext": "This is a top-secret message.",
    },
]


def run_grain_vectors():
    # make cipher object
    cipher = Grain128AEADv2()

    # just a line for terminal output
    sep = "─" * 80

    print(sep)
    print("  Grain-128AEADv2 — Encryption Test Vectors")
    print(sep)

    # run each vector one by one
    for vec in GRAIN_VECTORS:
        # hex to real bytes
        key_bytes = hex_to_bytes(vec["key_hex"])
        iv_bytes = hex_to_bytes(vec["iv_hex"])

        # plaintext to bytes
        # punctuation stays inside
        pt_bytes = vec["plaintext"].encode("utf-8")

        # encrypt and get states
        result = cipher.encrypt_bytes(key_bytes, iv_bytes, pt_bytes)

        # print input values
        print(f"\n  {vec['label']}")
        print(f"  Key (hex) : {vec['key_hex']}")
        print(f"  IV  (hex) : {vec['iv_hex']}")
        print(f"  Plaintext : {vec['plaintext'][:60]}{'…' if len(vec['plaintext']) > 60 else ''}")
        print()

        # state after loading key and IV
        print(f"  ── After Loading (Key & IV) ──")
        print(f"  NFSR : {result['loaded_nfsr_hex']}")
        print(f"  LFSR : {result['loaded_lfsr_hex']}")
        print()

        # state after 512 rounds
        print(f"  ── After Initialisation (512 rounds) ──")
        print(f"  NFSR : {result['init_nfsr_hex']}")
        print(f"  LFSR : {result['init_lfsr_hex']}")
        print()

        # ciphertext output
        print(f"  ── Ciphertext ──")
        print(f"  HEX  : {result['ciphertext_hex']}")
        print(sep)


# key wrapping fixed input
# this is for assignment table too
KEY_WRAP_VECTOR = {
    "password": "CYS201!",
    "salt_hex": "00112233445566778899aabbccddeeff",
    "iterations": 600_000,
    "ad_hex": "000102030405060708090a0b0c0d0e0f",
    "key_hex": "0123456789abcdef0123456789abcdef",
    "nonce_hex": "000102030405060708090a0b",
}


def run_key_wrap_vector():
    # short name
    vec = KEY_WRAP_VECTOR

    # line for printing
    sep = "─" * 80

    print(f"\n{sep}")
    print("  Key Wrapping Test Vector")
    print(sep)

    # print input first
    print(f"  Password   : {vec['password']}")
    print(f"  Salt (hex) : {vec['salt_hex']}")
    print(f"  Iterations : {vec['iterations']:,}")
    print(f"  AD   (hex) : {vec['ad_hex']}")
    print(f"  K_Grain    : {vec['key_hex']}")
    print(f"  V_AES (hex): {vec['nonce_hex']}")
    print()

    # change fixed hex values to bytes
    grain_key = hex_to_bytes(vec["key_hex"])
    salt = hex_to_bytes(vec["salt_hex"])
    aes_nonce = hex_to_bytes(vec["nonce_hex"])
    ad = hex_to_bytes(vec["ad_hex"])

    # wrap key with fixed salt and nonce
    # so output is repeatable
    result = wrap_key(
        grain_key, vec["password"], ad,
        salt=salt, aes_nonce=aes_nonce,
        iterations=vec["iterations"],
    )

    # print output values
    print(f"  ── Outputs ──")
    print(f"  Derived K_wrap (hex)  : {result['k_wrap_hex']}")
    print(f"  Encrypted Key  (hex)  : {result['encrypted_key']}")
    print(f"  Authentication Tag    : {result['mac']}")
    print(sep)


# run both checks
# this part only runs when this file is started directly
if __name__ == "__main__":
    run_grain_vectors()
    run_key_wrap_vector()