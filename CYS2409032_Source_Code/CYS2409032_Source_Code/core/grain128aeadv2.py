from core.bit_utils import (
    bytes_to_bits_lsb,
    bits_to_bytes_lsb,
    bits_to_hex,
)


# this file is only for Grain stream cipher part
# no Grain MAC here
# key wrap is not here either


class Grain128AEADv2:

    def __init__(self):
        # make empty LFSR
        # 128 bits, all zero first
        self.lfsr: list = [0] * 128

        # make empty NFSR also
        self.nfsr: list = [0] * 128

        # keep key bits here
        # later init phase needs them again
        self._key_bits: list = [0] * 128

    def _load(self, key_bytes: bytes, iv_bytes: bytes) -> tuple:
        # key check.key is 16 bytes.
        if len(key_bytes) != 16:
            raise ValueError("Key must be exactly 16 bytes / 128 bits.")

        # IV check
        # IV is 12 bytes
        if len(iv_bytes) != 12:
            raise ValueError("IV must be exactly 12 bytes / 96 bits.")

        # change key bytes to bits
        # Grain reads low bit first
        self._key_bits = bytes_to_bits_lsb(key_bytes)

        # IV uses same bit order
        iv_bits = bytes_to_bits_lsb(iv_bytes)

        # key goes into NFSR
        self.nfsr = list(self._key_bits)

        # LFSR first takes 96 IV bits
        # then many 1 bits
        # last one is 0
        self.lfsr = iv_bits[:96] + [1] * 31 + [0]

        # return this because GUI/report shows loaded state
        return list(self.nfsr), list(self.lfsr)

    def _l(self) -> int:
        # short name, otherwise formula is ugly
        s = self.lfsr

        # LFSR feedback from Grain formula
        return s[0] ^ s[7] ^ s[38] ^ s[70] ^ s[81] ^ s[96]

    def _f(self) -> int:
        # b is NFSR
        b = self.nfsr

        # NFSR feedback
        # do not change these indexes
        # they come from the Grain formula
        return (
            b[0] ^ b[26] ^ b[56] ^ b[91] ^ b[96]
            ^ (b[3] & b[67])
            ^ (b[11] & b[13])
            ^ (b[17] & b[18])
            ^ (b[27] & b[59])
            ^ (b[40] & b[48])
            ^ (b[61] & b[65])
            ^ (b[68] & b[84])
            ^ (b[22] & b[24] & b[25])
            ^ (b[70] & b[78] & b[82])
            ^ (b[88] & b[92] & b[93] & b[95])
        )

    def _h(self) -> int:
        # get both registers
        b, s = self.nfsr, self.lfsr

        # these bits are picked for h
        # looks messy but it is fixed by Grain
        x0, x1 = b[12], s[8]
        x2, x3 = s[13], s[20]
        x4, x5 = b[95], s[42]
        x6, x7 = s[60], s[79]
        x8 = s[94]

        # h uses AND first, then XOR together
        return (
            (x0 & x1) ^ (x2 & x3) ^ (x4 & x5)
            ^ (x6 & x7) ^ (x0 & x4 & x8)
        )

    def _y(self) -> int:
        # current register bits
        b, s = self.nfsr, self.lfsr

        # pre-output bit
        # h plus selected bits
        return (
            self._h()
            ^ s[93]
            ^ b[2] ^ b[15] ^ b[36] ^ b[45] ^ b[64] ^ b[73] ^ b[89]
        )

    def _initialise(self) -> tuple:
        # key bits saved from loading
        k = self._key_bits

        # 512 rounds before real encryption starts
        for t in range(512):
            # calculate first
            # state not shifted yet
            l_fb = self._l()

            # same idea for NFSR
            f_fb = self._f()

            # y also uses old state
            y = self._y()

            # save s0 before shift removes it
            s0 = self.lfsr[0]

            # shift both registers one step
            # empty last bit filled later
            self.lfsr = self.lfsr[1:] + [0]
            self.nfsr = self.nfsr[1:] + [0]

            # first part of init
            # y is fed back
            if t <= 319:
                self.lfsr[127] = l_fb ^ y
                self.nfsr[127] = s0 ^ f_fb ^ y

            # middle part
            # y and key bits are used
            elif t <= 383:
                self.lfsr[127] = l_fb ^ y ^ k[t - 256]
                self.nfsr[127] = s0 ^ f_fb ^ y ^ k[t - 320]

            # last part
            # normal update only
            else:
                self.lfsr[127] = l_fb
                self.nfsr[127] = s0 ^ f_fb

        # this is state after 512 rounds
        # GUI/report uses it
        return list(self.nfsr), list(self.lfsr)

    def _generate_keystream(self, length: int) -> list:
        # store keystream here
        keystream = []

        # two clocks give one useful keystream bit
        for t in range(2 * length):
            # feedbacks before state moves
            l_fb = self._l()
            f_fb = self._f()

            # save old s0
            s0 = self.lfsr[0]

            # only even t gives output bit
            if t % 2 == 0:
                keystream.append(self._y())

            # running update
            # no y feedback here
            self.lfsr = self.lfsr[1:] + [l_fb]
            self.nfsr = self.nfsr[1:] + [s0 ^ f_fb]

        # same length as plaintext bits
        return keystream

    def encrypt_bits(
        self,
        key_bytes: bytes,
        iv_bytes: bytes,
        plaintext_bits: list,
    ) -> dict:
        # load key and IV first
        loaded_nfsr, loaded_lfsr = self._load(key_bytes, iv_bytes)

        # do 512 init rounds
        init_nfsr, init_lfsr = self._initialise()

        # number of bits to encrypt
        L = len(plaintext_bits)

        # make keystream bits
        keystream = self._generate_keystream(L)

        # XOR plaintext with keystream
        # this gives ciphertext bits
        ct_bits = [plaintext_bits[i] ^ keystream[i] for i in range(L)]

        # return everything needed by GUI and tests
        return {
            "loaded_nfsr": loaded_nfsr,
            "loaded_lfsr": loaded_lfsr,
            "init_nfsr": init_nfsr,
            "init_lfsr": init_lfsr,
            "ciphertext_bits": ct_bits,
        }

    def decrypt_bits(
        self,
        key_bytes: bytes,
        iv_bytes: bytes,
        ciphertext_bits: list,
    ) -> dict:
        # stream cipher decrypt is same XOR work
        # so reuse encrypt_bits
        result = self.encrypt_bits(key_bytes, iv_bytes, ciphertext_bits)

        # result key name changes to plaintext_bits
        return {
            "loaded_nfsr": result["loaded_nfsr"],
            "loaded_lfsr": result["loaded_lfsr"],
            "init_nfsr": result["init_nfsr"],
            "init_lfsr": result["init_lfsr"],
            "plaintext_bits": result["ciphertext_bits"],
        }

    def encrypt_bytes(
        self,
        key_bytes: bytes,
        iv_bytes: bytes,
        plaintext_bytes: bytes,
    ) -> dict:
        # normal input bytes must become Grain bit order
        pt_bits = bytes_to_bits_lsb(plaintext_bytes)

        # encrypt bit list
        result = self.encrypt_bits(key_bytes, iv_bytes, pt_bits)

        # ciphertext bits back to bytes
        ct_bytes = bits_to_bytes_lsb(result["ciphertext_bits"])

        # return byte result and hex strings for display
        return {
            **result,
            "ciphertext_bytes": ct_bytes,
            "ciphertext_hex": ct_bytes.hex(),
            "loaded_nfsr_hex": bits_to_hex(result["loaded_nfsr"]),
            "loaded_lfsr_hex": bits_to_hex(result["loaded_lfsr"]),
            "init_nfsr_hex": bits_to_hex(result["init_nfsr"]),
            "init_lfsr_hex": bits_to_hex(result["init_lfsr"]),
        }

    def decrypt_bytes(
        self,
        key_bytes: bytes,
        iv_bytes: bytes,
        ciphertext_bytes: bytes,
    ) -> dict:
        # ciphertext bytes to Grain bits
        ct_bits = bytes_to_bits_lsb(ciphertext_bytes)

        # decrypt bit list
        result = self.decrypt_bits(key_bytes, iv_bytes, ct_bits)

        # plaintext bits back to bytes
        pt_bytes = bits_to_bytes_lsb(result["plaintext_bits"])

        # text may contain broken utf-8
        # replace avoids program crash
        return {
            **result,
            "plaintext_bytes": pt_bytes,
            "plaintext_text": pt_bytes.decode("utf-8", errors="replace"),
            "plaintext_hex": pt_bytes.hex(),
            "loaded_nfsr_hex": bits_to_hex(result["loaded_nfsr"]),
            "loaded_lfsr_hex": bits_to_hex(result["loaded_lfsr"]),
            "init_nfsr_hex": bits_to_hex(result["init_nfsr"]),
            "init_lfsr_hex": bits_to_hex(result["init_lfsr"]),
        }