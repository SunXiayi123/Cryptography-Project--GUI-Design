import secrets
# helper functions for byte / bit change
# Grain part needs LSB-first order
# so byte 0x01 will be read as 1 then 0 then 0 ...
def bytes_to_bits_lsb(data: bytes) -> list:
    # put all bits in this list
    bits = []
    # read every byte
    for byte in data:
        # take bit from low side first
        # i = 0 is the lowest bit
        for i in range(8):
            bits.append((byte >> i) & 1)
    # flat bit list
    return bits

def bits_to_bytes_lsb(bits: list) -> bytes:
    # bytes need groups of 8 bits
    # add zero bits if the last group is not full
    padded = bits + [0] * ((-len(bits)) % 8)
    # use bytearray first, easier to add byte by byte
    result = bytearray()
    # handle 8 bits each time
    for i in range(0, len(padded), 8):
        byte = 0
        # put every bit back to its old position
        # because this is still LSB-first
        for j in range(8):
            byte |= padded[i + j] << j
        # save one finished byte
        result.append(byte)
    # return normal bytes
    return bytes(result)

def bits_to_hex(bits: list) -> str:
    # first change bits back to bytes
    # then use normal hex output
    return bits_to_bytes_lsb(bits).hex()

def hex_to_bits_lsb(hex_str: str) -> list:
    # hex text goes to bytes first
    # then bytes go to LSB-first bit list
    return bytes_to_bits_lsb(hex_to_bytes(hex_str))

# normal byte / hex helpers
# these are mainly for input, output, and file display
# not for changing the Grain bit order by themselves

def bytes_to_hex(data: bytes) -> str:
    # normal bytes to lowercase hex
    return data.hex()

def hex_to_bytes(hex_str: str) -> bytes:
    # clean the input first
    # user may type 0x or spaces, so remove them
    cleaned = hex_str.strip().lower().replace("0x", "").replace(" ", "")
    # final hex text becomes real bytes
    return bytes.fromhex(cleaned)

# random values used by the program
# secrets is used because keys and nonce should not use normal random

def generate_random_key() -> bytes:
    # Grain key
    # 16 bytes is 128 bits
    return secrets.token_bytes(16)

def generate_random_iv() -> bytes:
    # Grain IV
    # 12 bytes is 96 bits
    return secrets.token_bytes(12)

def generate_random_salt() -> bytes:
    # PBKDF2 salt
    # use 16 bytes here
    return secrets.token_bytes(16)

def generate_random_aes_nonce() -> bytes:
    # AES-CCM nonce
    # use 12 bytes
    return secrets.token_bytes(12)
