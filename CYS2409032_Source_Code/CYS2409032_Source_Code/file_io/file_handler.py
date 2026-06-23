import os

# file save / read stuff
# mainly for .enc and .dec files

def save_enc_file(iv_bytes: bytes, ciphertext_bytes: bytes, filepath: str) -> None:
    # .enc file should end with .enc
    # if user did not type it, add it here
    if not filepath.endswith(".enc"):
        filepath += ".enc"

    # write binary file
    # format is IV first, then ciphertext
    with open(filepath, "wb") as fh:
        fh.write(iv_bytes + ciphertext_bytes)

def load_enc_file(filepath: str) -> tuple:
    # read the whole .enc file
    with open(filepath, "rb") as fh:
        data = fh.read()

    # .enc must have 12 bytes IV
    # and at least 1 byte ciphertext
    # so minimum is 13 bytes
    if len(data) < 13:
        raise ValueError(
            f"Invalid .enc file '{os.path.basename(filepath)}': "
            f"expected 12-byte IV plus at least 1 byte ciphertext, got {len(data)} byte(s)."
        )

    # first 12 bytes is IV
    # rest is ciphertext
    return data[:12], data[12:]

def save_dec_file(plaintext_bytes: bytes, filepath: str) -> None:
    # .dec file should end with .dec
    # add it if missing
    if not filepath.endswith(".dec"):
        filepath += ".dec"

    # save plaintext bytes
    # no IV here, just decrypted data
    with open(filepath, "wb") as fh:
        fh.write(plaintext_bytes)

def read_plaintext_file(filepath: str) -> bytes:
    # read input file as raw bytes
    # caller decides text or hex later
    with open(filepath, "rb") as fh:
        return fh.read()