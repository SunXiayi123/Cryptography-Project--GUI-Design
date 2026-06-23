import re
# check input stuff
# mainly for GUI
# user sometimes type messy hex
def _clean_hex(s: str) -> str:
    # clean it first
    # 0x no need
    # spaces also no need
    return s.strip().lower().replace("0x", "").replace(" ", "")

def is_valid_hex(s: str) -> bool:
    # clean first ah
    c = _clean_hex(s)

    # empty one cannot
    # only hex letters and numbers
    return bool(c) and bool(re.fullmatch(r"[0-9a-f]+", c))

def is_valid_key_hex(s: str) -> bool:
    # key length check
    # 16 bytes means 32 hex
    c = _clean_hex(s)

    # must be hex, also length must right
    return is_valid_hex(c) and len(c) == 32

def is_valid_iv_hex(s: str) -> bool:
    # IV length check
    # 12 bytes, so 24 hex
    c = _clean_hex(s)

    # same check, just different length
    return is_valid_hex(c) and len(c) == 24

def is_valid_ciphertext_hex(s: str) -> bool:
    # ciphertext box has IV in front
    # first 24 hex is IV
    # after that need at least 1 byte ciphertext
    c = _clean_hex(s)

    # also length must be even
    # because 2 hex chars make 1 byte
    return is_valid_hex(c) and len(c) >= 26 and len(c) % 2 == 0

def sanitize_hex(s: str) -> str:
    # just give cleaned hex
    # other code can use this
    return _clean_hex(s)

def validate_key_or_raise(hex_str: str) -> bytes:
    # clean user input
    cleaned = sanitize_hex(hex_str)
    # nothing typed
    if not cleaned:
        raise ValueError("Key input is empty.")
    # not hex
    # like g or z, cannot use
    if not is_valid_hex(cleaned):
        raise ValueError(
            "Key is not a valid hexadecimal string.\n"
            "Only characters 0-9 and a-f are allowed."
        )
    # size wrong
    # key must be 128-bit
    if len(cleaned) != 32:
        raise ValueError(
            "Key must be exactly 32 hex characters (128 bits / 16 bytes).\n"
            f"Got: '{hex_str.strip()}' ({len(cleaned)} hex chars)."
        )
    # ok, make bytes
    return bytes.fromhex(cleaned)

def validate_iv_or_raise(hex_str: str) -> bytes:
    # clean user input
    cleaned = sanitize_hex(hex_str)
    # empty IV
    if not cleaned:
        raise ValueError("IV input is empty.")
    # bad hex
    # this catches wrong letters
    if not is_valid_hex(cleaned):
        raise ValueError(
            "IV is not a valid hexadecimal string.\n"
            "Only characters 0-9 and a-f are allowed."
        )
    # IV size wrong
    # this task uses 96-bit IV
    if len(cleaned) != 24:
        raise ValueError(
            "IV must be exactly 24 hex characters (96 bits / 12 bytes).\n"
            f"Got: '{hex_str.strip()}' ({len(cleaned)} hex chars)."
        )
    # ok, make bytes
    return bytes.fromhex(cleaned)

def validate_ciphertext_or_raise(hex_str: str) -> bytes:
    # this input is IV + ciphertext
    # too short means no real ciphertext
    if not is_valid_ciphertext_hex(hex_str):
        raise ValueError(
            "Ciphertext input must be a hex string with at least 26 characters "
            "(24 hex for IV + ≥2 hex for ciphertext)."
        )

    # make full bytes first
    raw = bytes.fromhex(sanitize_hex(hex_str))
    # first 12 bytes is IV
    # the rest is ciphertext
    return raw[:12], raw[12:]