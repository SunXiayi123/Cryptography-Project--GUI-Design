from core.grain128aeadv2 import Grain128AEADv2
from core.bit_utils import bytes_to_bits_lsb, bits_to_bytes_lsb

# small helper
# if bytes are not clean utf-8, still show something
def safe_text(data: bytes) -> str:
    return data.decode("utf-8", errors="replace")

# clean user hex input
# user may type spaces or new line
def clean_hex(s: str) -> str:
    return s.strip().replace(" ", "").replace("\n", "")

# TC5 test starts here
# bit-level error test
# GUI is byte-level, so this script does bit flip/insert/delete
print("TC5 Manual Bit-Level Error Propagation Test")
print("=" * 60)

# ask user input
# key is 16 bytes
key_hex = clean_hex(input("Enter 128-bit key in HEX: "))

# IV is 12 bytes
iv_hex = clean_hex(input("Enter 96-bit IV in HEX: "))

# plaintext is normal text
plaintext_text = input("Enter plaintext: ")

# convert hex to real bytes
key = bytes.fromhex(key_hex)
iv = bytes.fromhex(iv_hex)

# text to bytes
plaintext = plaintext_text.encode("utf-8")

# make cipher object for encryption
grain_enc = Grain128AEADv2()

# encrypt original plaintext first
enc_result = grain_enc.encrypt_bytes(key, iv, plaintext)

# take ciphertext bytes only
ciphertext = enc_result["ciphertext_bytes"]

# show original data
print("\nOriginal plaintext:")
print(safe_text(plaintext))

print("\nOriginal ciphertext hex:")
print(ciphertext.hex())

# TC5-i
# flip one bit in ciphertext
# here I flip the lowest bit of first byte
ct_flip = bytearray(ciphertext)
ct_flip[0] ^= 0x01

# decrypt changed ciphertext
grain_dec_flip = Grain128AEADv2()
dec_flip = grain_dec_flip.decrypt_bytes(key, iv, bytes(ct_flip))
pt_flip = dec_flip["plaintext_bytes"]

# show flip result
print("\nTC5-i: One-bit flip")
print("Changed the first ciphertext bit.")
print("Modified ciphertext hex:")
print(bytes(ct_flip).hex())
print("Decrypted result:")
print(safe_text(pt_flip))

# TC5-ii
# insert one bit at the front
# this changes bit alignment
ct_bits = bytes_to_bits_lsb(ciphertext)
ct_insert_bits = [0] + ct_bits
ct_insert = bits_to_bytes_lsb(ct_insert_bits)

# decrypt inserted-bit ciphertext
grain_dec_insert = Grain128AEADv2()
dec_insert = grain_dec_insert.decrypt_bytes(key, iv, ct_insert)
pt_insert = dec_insert["plaintext_bytes"]

# show insertion result
print("\nTC5-ii: One-bit insertion")
print("Inserted one bit 0 at the beginning of the ciphertext bit sequence.")
print("Modified ciphertext hex:")
print(ct_insert.hex())
print("Decrypted result:")
print(safe_text(pt_insert))

# TC5-iii
# delete the first bit
# this also shifts later bits
ct_delete_bits = ct_bits[1:]
ct_delete = bits_to_bytes_lsb(ct_delete_bits)

# decrypt deleted-bit ciphertext
grain_dec_delete = Grain128AEADv2()
dec_delete = grain_dec_delete.decrypt_bytes(key, iv, ct_delete)
pt_delete = dec_delete["plaintext_bytes"]

# show deletion result
print("\nTC5-iii: One-bit deletion")
print("Deleted the first bit of the ciphertext bit sequence.")
print("Modified ciphertext hex:")
print(ct_delete.hex())
print("Decrypted result:")
print(safe_text(pt_delete))

# short result summary
# flip only changes one matching bit
# insert/delete makes later bits go wrong
print("\nConclusion:")
print("A one-bit flip changes only the corresponding plaintext bit.")
print("One-bit insertion and one-bit deletion shift the bit alignment,")
print("so the later ciphertext bits are decrypted with wrong keystream positions.")

