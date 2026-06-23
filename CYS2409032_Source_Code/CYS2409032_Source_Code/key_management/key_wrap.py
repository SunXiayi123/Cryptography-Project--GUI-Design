import json
import secrets

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag


# key wrapping file
# this protects the Grain key
# Grain bit order is not used here
# here everything is normal bytes


def derive_wrapping_key(
    password: str,
    salt: bytes,
    iterations: int = 600_000,
) -> bytes:
    # make K_wrap from password
    # password is not used directly as AES key
    # PBKDF2 makes it into 16 bytes

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )

    # convert password string to bytes
    # then derive final wrapping key
    return kdf.derive(password.encode("utf-8"))


def wrap_key(
    grain_key: bytes,
    password: str,
    ad: bytes,
    salt: bytes = None,
    aes_nonce: bytes = None,
    iterations: int = 600_000,
) -> dict:
    # wrap the Grain key
    # input is the real 16-byte Grain key
    # output is data for .key file

    # no salt given, make one
    if salt is None:
        salt = secrets.token_bytes(16)

    # no AES nonce given, make one
    if aes_nonce is None:
        aes_nonce = secrets.token_bytes(12)

    # get AES wrapping key from password
    k_wrap = derive_wrapping_key(password, salt, iterations)

    # AES-CCM object
    # tag length is 16 bytes
    aesccm = AESCCM(k_wrap, tag_length=16)

    # encrypt Grain key
    # AD is checked by AES-CCM too
    # output is ciphertext + tag
    ct_and_tag = aesccm.encrypt(aes_nonce, grain_key, ad)

    # first 16 bytes is encrypted Grain key
    encrypted_key = ct_and_tag[:16]

    # last 16 bytes is MAC tag
    mac_tag = ct_and_tag[16:]

    # return all values needed later
    # k_wrap_hex is only for GUI display
    return {
        "salt": salt.hex(),
        "iterations": iterations,
        "nonce": aes_nonce.hex(),
        "mac": mac_tag.hex(),
        "encrypted_key": encrypted_key.hex(),
        "k_wrap_hex": k_wrap.hex(),
    }


def unwrap_key(
    wrapped: dict,
    password: str,
    ad: bytes,
) -> bytes:
    # unwrap the Grain key
    # password and AD must be same as before
    # if not same, AES-CCM will fail

    # read fields from .key data
    salt = bytes.fromhex(wrapped["salt"])
    iterations = int(wrapped["iterations"])
    aes_nonce = bytes.fromhex(wrapped["nonce"])
    mac_tag = bytes.fromhex(wrapped["mac"])
    encrypted_key = bytes.fromhex(wrapped["encrypted_key"])

    # rebuild same wrapping key from password
    k_wrap = derive_wrapping_key(password, salt, iterations)

    # AES-CCM object again
    aesccm = AESCCM(k_wrap, tag_length=16)

    # decrypt needs ciphertext + tag together
    try:
        grain_key = aesccm.decrypt(aes_nonce, encrypted_key + mac_tag, ad)
        return grain_key

    # wrong password, wrong AD, or changed file comes here
    except InvalidTag:
        raise ValueError(
            "Authentication failed.\n"
            "Possible causes: wrong password, wrong associated data, "
            "or the .key file has been tampered with."
        )


# fields saved into real .key file
# do not save k_wrap_hex
_DISK_FIELDS = ("salt", "iterations", "nonce", "mac", "encrypted_key")


def save_key_file(wrapped: dict, filepath: str) -> None:
    # save .key file
    # only save required fields
    # display-only K_wrap is left out

    disk_data = {k: wrapped[k] for k in _DISK_FIELDS if k in wrapped}

    # write JSON file
    with open(filepath, "w", encoding="utf-8") as fh:
        json.dump(disk_data, fh, indent=2)


def load_key_file(filepath: str) -> dict:
    # load .key JSON file
    with open(filepath, "r", encoding="utf-8") as fh:
        data = json.load(fh)

    # quick field check
    # missing field means bad .key file
    for field in _DISK_FIELDS:
        if field not in data:
            raise ValueError(f"Invalid .key file: missing field '{field}'.")

    return data