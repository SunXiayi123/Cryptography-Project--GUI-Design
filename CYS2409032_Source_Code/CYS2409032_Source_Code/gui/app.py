import os
import sys
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext, simpledialog


# GUI file
# most code here is only for the window
# real Grain code is in core/grain128aeadv2.py
# key wrap code is in key_management/key_wrap.py

# path fix
# sometimes Python cannot find project folders
# so I add the project root here
_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# put root into Python path
# if it already exists, no need to add again
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)


from core.grain128aeadv2 import Grain128AEADv2

from core.bit_utils import (
    generate_random_key, generate_random_iv,
    generate_random_salt, generate_random_aes_nonce,
    bytes_to_hex, hex_to_bytes,
)

from core.validators import (
    validate_key_or_raise, validate_iv_or_raise,
    sanitize_hex, is_valid_hex,
)

from key_management.key_wrap import (
    wrap_key, unwrap_key, save_key_file, load_key_file,
)

from file_io.file_handler import (
    save_enc_file, load_enc_file,
    save_dec_file, read_plaintext_file,
)


# GUI colours
# just for the window look
# this does not change crypto work
# dark colours make hex easier to read
BG = "#1e1e2e"
BG_FRAME = "#2a2a3e"
BG_ENTRY = "#313145"
FG = "#cdd6f4"
FG_LABEL = "#89b4fa"
FG_ACCENT = "#a6e3a1"
FG_WARN = "#f38ba8"
BTN_BG = "#45475a"
BTN_FG = "#cdd6f4"

# fonts
# mono is good for hex
# normal sans for labels
# bold one for buttons and titles
MONO = ("Courier New", 9)
SANS = ("Segoe UI", 9)
SANS_B = ("Segoe UI", 9, "bold")
TITLE_F = ("Segoe UI", 10, "bold")


def _entry(parent, width=42, **kw) -> tk.Entry:
    # make one input box
    # same style everywhere
    # key, IV, password boxes use this
    return tk.Entry(
        parent, width=width, font=MONO,
        bg=BG_ENTRY, fg=FG, insertbackground=FG,
        relief="flat", **kw,
    )


def _btn(parent, text, cmd, width=22, **kw) -> tk.Button:
    # make one button
    # cmd runs when user clicks
    # this keeps button style same
    return tk.Button(
        parent, text=text, command=cmd, width=width,
        bg=BTN_BG, fg=BTN_FG, font=SANS_B,
        relief="flat", cursor="hand2", **kw,
    )


def _label(parent, text, **kw) -> tk.Label:
    # small label text
    # used many times in GUI
    # saves repeated colour code
    return tk.Label(
        parent, text=text, bg=BG_FRAME, fg=FG_LABEL,
        font=SANS, **kw
    )


def _section(parent, title, **kw) -> tk.LabelFrame:
    # big frame box
    # section 1, 2, 3, 4 all use this
    # just a container with title
    return tk.LabelFrame(
        parent, text=f"  {title}  ",
        bg=BG_FRAME, fg=FG_ACCENT, font=TITLE_F,
        relief="groove", bd=2, **kw,
    )


def _text(parent, height=3, width=58, state="normal", **kw) -> scrolledtext.ScrolledText:
    # bigger text box
    # ciphertext can be long
    # states are also long
    # so scrolled text is easier
    return scrolledtext.ScrolledText(
        parent, height=height, width=width, font=MONO,
        bg=BG_ENTRY, fg=FG, insertbackground=FG,
        state=state, relief="flat", wrap="word", **kw,
    )


def _set_text(widget: scrolledtext.ScrolledText, value: str):
    # unlock first
    # remove old text
    # put new text in
    # lock again after that
    widget.configure(state="normal")
    widget.delete("1.0", tk.END)
    widget.insert(tk.END, value)
    widget.configure(state="disabled")


# main GUI class
# all widgets and button actions are inside here
# it inherits from tk.Tk
class GrainApp(tk.Tk):

    def __init__(self):
        super().__init__()

        # window title
        # useful for screenshots too
        self.title("Grain-128AEADv2 Secure Storage System — CYS201")

        # background colour
        self.configure(bg=BG)

        # allow resize
        self.resizable(True, True)

        # cipher object
        # GUI itself does not do Grain math
        # this object does encryption/decryption
        self._cipher = Grain128AEADv2()

        # current key bytes
        # empty first
        self._current_key_bytes: bytes = b""

        # current IV bytes
        # also empty first
        self._current_iv_bytes: bytes = b""

        # last encryption result
        # save .enc button needs it later
        self._last_enc_result: dict = {}

        # last decryption result
        # save .dec button needs it later
        self._last_dec_result: dict = {}

        # auto IV checkbox
        # default is on
        self._auto_iv_var = tk.BooleanVar(value=True)

        # input modes
        # ASCII or HEX
        self._enc_mode_var = tk.StringVar(value="ASCII")
        self._dec_mode_var = tk.StringVar(value="ASCII")

        # AD mode
        # Text or Hex
        self._ad_mode_var = tk.StringVar(value="Text")

        # build all GUI parts
        self._build_ui()

        # bottom message first text
        self._status("Ready.")

    def _build_ui(self):
        # outer frame
        # everything sits inside this
        outer = tk.Frame(self, bg=BG, padx=8, pady=8)
        outer.pack(fill="both", expand=True)

        # top row
        # section 1 and section 2 side by side
        top = tk.Frame(outer, bg=BG)
        top.pack(fill="x", pady=(0, 6))
        self._build_section1(top)
        self._build_section2(top)

        # middle row
        # encryption and decryption area
        self._build_section3(outer)

        # bottom row
        # internal states
        self._build_section4(outer)

        # status bar
        # show ready, errors, save message, etc.
        self._status_var = tk.StringVar(value="")
        tk.Label(
            outer, textvariable=self._status_var,
            bg=BG, fg=FG_ACCENT, font=SANS, anchor="w",
        ).pack(fill="x", pady=(4, 0))

    def _build_section1(self, parent):
        # section 1
        # key input
        # key generation
        # key wrapping and loading
        frm = _section(parent, "1  KEY MANAGEMENT  (128-bit K_Grain)")
        frm.pack(side="left", fill="both", expand=True, padx=(0, 4))

        # key input row
        # user can type hex key here
        r = tk.Frame(frm, bg=BG_FRAME)
        r.pack(fill="x", padx=6, pady=(6, 2))

        _label(r, "Hex Key (K_Grain):").pack(side="left")

        self._key_entry = _entry(r, width=34)
        self._key_entry.pack(side="left", padx=4)

        _btn(r, "GENERATE KEY", self._generate_key, width=14).pack(side="left")

        # wrapping box
        # password and AD are here
        wrap_frm = tk.LabelFrame(
            frm, text="  KEY WRAPPING & STORAGE  ",
            bg=BG_FRAME, fg=FG, font=SANS_B,
            relief="groove", bd=1
        )
        wrap_frm.pack(fill="x", padx=6, pady=4)

        # password row
        # show bullet, not real password
        r2 = tk.Frame(wrap_frm, bg=BG_FRAME)
        r2.pack(fill="x", padx=4, pady=2)

        _label(r2, "Password:").pack(side="left")

        self._pw_entry = _entry(r2, width=20, show="•")
        self._pw_entry.pack(side="left", padx=4)

        # AD row
        # can be text or hex
        r3 = tk.Frame(wrap_frm, bg=BG_FRAME)
        r3.pack(fill="x", padx=4, pady=2)

        _label(r3, "Associated Data (AD):").pack(side="left")

        self._ad_entry = _entry(r3, width=18)
        self._ad_entry.pack(side="left", padx=4)

        tk.Radiobutton(
            r3, text="Text", variable=self._ad_mode_var, value="Text",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        tk.Radiobutton(
            r3, text="Hex", variable=self._ad_mode_var, value="Hex",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        # buttons row
        # save .key or load .key
        r4 = tk.Frame(wrap_frm, bg=BG_FRAME)
        r4.pack(fill="x", padx=4, pady=4)

        _btn(r4, "WRAP & SAVE .KEY FILE", self._wrap_and_save, width=22).pack(side="left", padx=2)
        _btn(r4, "LOAD .KEY FILE", self._load_key_file, width=16).pack(side="left", padx=2)

        # display K_wrap
        # just for showing result
        r5 = tk.Frame(wrap_frm, bg=BG_FRAME)
        r5.pack(fill="x", padx=4, pady=2)

        _label(r5, "Derived K_wrap (display only):").pack(side="left")

        self._kwrap_text = _text(r5, height=1, width=36, state="disabled")
        self._kwrap_text.pack(side="left", padx=4)

    def _build_section2(self, parent):
        # section 2
        # IV input and IV generation
        frm = _section(parent, "2  NONCE / IV MANAGEMENT  (96-bit V_Grain)")
        frm.pack(side="left", fill="both", expand=True, padx=(4, 0))

        # IV row
        r = tk.Frame(frm, bg=BG_FRAME)
        r.pack(fill="x", padx=6, pady=(6, 2))

        _label(r, "Hex Nonce (V_Grain):").pack(side="left")

        self._iv_entry = _entry(r, width=28)
        self._iv_entry.pack(side="left", padx=4)

        _btn(r, "GENERATE IV", self._generate_iv, width=12).pack(side="left")

        # auto IV checkbox
        # safer for encryption
        r2 = tk.Frame(frm, bg=BG_FRAME)
        r2.pack(fill="x", padx=6, pady=2)

        tk.Checkbutton(
            r2, text="Auto-generate unique IV for each encryption",
            variable=self._auto_iv_var,
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS,
        ).pack(side="left")

        # small warning text
        # IV is saved before ciphertext
        info = (
            "The IV (96-bit nonce) is automatically prepended\n"
            "to the ciphertext and stored in the .enc file.\n"
            "Never reuse the same (Key, IV) pair."
        )

        tk.Label(
            frm, text=info, bg=BG_FRAME, fg=FG, font=SANS,
            justify="left", anchor="w"
        ).pack(fill="x", padx=6, pady=6)

    def _build_section3(self, parent):
        # section 3
        # encryption and decryption workflow
        # left = input/actions
        # middle = process buttons
        # right = outputs
        frm = _section(parent, "3  ENCRYPTION & DECRYPTION WORKFLOWS")
        frm.pack(fill="both", expand=True, pady=(0, 6))

        # left column
        col_actions = tk.Frame(frm, bg=BG_FRAME, width=240)
        col_actions.pack(side="left", fill="y", padx=(6, 2), pady=4)
        col_actions.pack_propagate(False)

        # middle column
        col_process = tk.Frame(frm, bg=BG_FRAME, width=130)
        col_process.pack(side="left", fill="y", padx=2, pady=4)
        col_process.pack_propagate(False)

        # right column
        col_output = tk.Frame(frm, bg=BG_FRAME)
        col_output.pack(side="left", fill="both", expand=True, padx=(2, 6), pady=4)

        # file workflow label
        _label(col_actions, "─── File Workflow ───").pack(anchor="w")

        # load plaintext file
        _btn(
            col_actions, "LOAD PLAINTEXT FILE (Enc.)",
            self._load_plaintext_file, width=28
        ).pack(pady=2, anchor="w")

        # input mode radio buttons
        r_mode = tk.Frame(col_actions, bg=BG_FRAME)
        r_mode.pack(fill="x", pady=2)

        _label(r_mode, "Input Mode:").pack(side="left")

        tk.Radiobutton(
            r_mode, text="ASCII", variable=self._enc_mode_var, value="ASCII",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        tk.Radiobutton(
            r_mode, text="HEX", variable=self._enc_mode_var, value="HEX",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        # load encrypted file
        _btn(
            col_actions, "LOAD .ENC FILE",
            self._load_enc_file, width=28
        ).pack(pady=2, anchor="w")

        # small gap
        tk.Frame(col_actions, bg=BG_FRAME, height=6).pack()

        # manual input area
        _label(col_actions, "─── Manual Input ───").pack(anchor="w")

        self._manual_input = _text(col_actions, height=5, width=32)
        self._manual_input.configure(state="normal")
        self._manual_input.pack(pady=2, fill="x")

        # manual mode row
        r_mode2 = tk.Frame(col_actions, bg=BG_FRAME)
        r_mode2.pack(fill="x", pady=2)

        _label(r_mode2, "Manual Mode:").pack(side="left")

        tk.Radiobutton(
            r_mode2, text="ASCII", variable=self._dec_mode_var, value="ASCII",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        tk.Radiobutton(
            r_mode2, text="HEX", variable=self._dec_mode_var, value="HEX",
            bg=BG_FRAME, fg=FG, selectcolor=BG_ENTRY, font=SANS
        ).pack(side="left")

        # manual encrypt/decrypt buttons
        r_enc_dec = tk.Frame(col_actions, bg=BG_FRAME)
        r_enc_dec.pack(fill="x", pady=2)

        _btn(r_enc_dec, "ENCRYPT INPUT", self._encrypt_manual, width=15).pack(side="left", padx=2)
        _btn(r_enc_dec, "DECRYPT INPUT", self._decrypt_manual, width=15).pack(side="left", padx=2)

        # process buttons
        _label(col_process, "─── Process ───").pack(pady=(0, 6))
        _btn(col_process, "ENCRYPT", self._encrypt_file, width=12).pack(pady=4)
        _btn(col_process, "DECRYPT", self._decrypt_file, width=12).pack(pady=4)

        # ciphertext output
        _label(col_output, "Self-Contained Output  (IV ‖ Ciphertext, HEX):").pack(anchor="w")

        self._ct_output = _text(col_output, height=4, state="disabled")
        self._ct_output.pack(fill="x", pady=2)

        _btn(col_output, "SAVE .ENC FILE", self._save_enc_file, width=18).pack(anchor="w", pady=2)

        # gap
        tk.Frame(col_output, bg=BG_FRAME, height=4).pack()

        # plaintext output
        _label(col_output, "Recovered Plaintext:").pack(anchor="w")

        r_pt = tk.Frame(col_output, bg=BG_FRAME)
        r_pt.pack(fill="x", pady=2)

        _label(r_pt, "ASCII:").pack(side="left")

        self._pt_ascii = _text(r_pt, height=3, width=28, state="disabled")
        self._pt_ascii.pack(side="left", padx=4)

        _label(r_pt, "HEX:").pack(side="left")

        self._pt_hex = _text(r_pt, height=3, width=28, state="disabled")
        self._pt_hex.pack(side="left", padx=4)

        _btn(col_output, "SAVE .DEC FILE", self._save_dec_file, width=18).pack(anchor="w", pady=2)

    def _build_section4(self, parent):
        # section 4
        # show internal states
        # loaded state = after key and IV loading
        # init state = after 512 rounds
        frm = _section(parent, "4  ALGORITHM INTERNAL STATES MONITOR  (Encryption / Decryption)")
        frm.pack(fill="x")

        cols = tk.Frame(frm, bg=BG_FRAME)
        cols.pack(fill="x", padx=6, pady=6)

        # left side
        # states after loading
        left = tk.Frame(cols, bg=BG_FRAME)
        left.pack(side="left", fill="x", expand=True)

        _label(left, "A.  States After Loading (Key & IV):").pack(anchor="w")

        rn = tk.Frame(left, bg=BG_FRAME)
        rn.pack(fill="x", pady=1)

        _label(rn, "NFSR (Hex):").pack(side="left")

        self._load_nfsr = _text(rn, height=1, width=40, state="disabled")
        self._load_nfsr.pack(side="left", padx=4)

        rl = tk.Frame(left, bg=BG_FRAME)
        rl.pack(fill="x", pady=1)

        _label(rl, "LFSR  (Hex):").pack(side="left")

        self._load_lfsr = _text(rl, height=1, width=40, state="disabled")
        self._load_lfsr.pack(side="left", padx=4)

        # small gap between two state columns
        tk.Frame(cols, bg=BG_FRAME, width=12).pack(side="left")

        # right side
        # states after initialisation
        right = tk.Frame(cols, bg=BG_FRAME)
        right.pack(side="left", fill="x", expand=True)

        _label(right, "B.  States After Initialisation (512 rounds):").pack(anchor="w")

        rn2 = tk.Frame(right, bg=BG_FRAME)
        rn2.pack(fill="x", pady=1)

        _label(rn2, "NFSR (Hex):").pack(side="left")

        self._init_nfsr = _text(rn2, height=1, width=40, state="disabled")
        self._init_nfsr.pack(side="left", padx=4)

        rl2 = tk.Frame(right, bg=BG_FRAME)
        rl2.pack(fill="x", pady=1)

        _label(rl2, "LFSR  (Hex):").pack(side="left")

        self._init_lfsr = _text(rl2, height=1, width=40, state="disabled")
        self._init_lfsr.pack(side="left", padx=4)

    def _status(self, msg: str, error: bool = False):
        # bottom status message
        # green for normal
        # pink/red for error
        color = FG_WARN if error else FG_ACCENT
        self._status_var.set(f"  ▶  {msg}")

        # update label colour
        # this try is just to avoid Tkinter weird crash
        try:
            self.nametowidget(str(self.winfo_children()[-1])).configure(fg=color)
        except Exception:
            pass

    def _get_key(self) -> bytes:
        # read key from GUI box
        # validator checks hex and size
        return validate_key_or_raise(self._key_entry.get())

    def _get_iv(self) -> bytes:
        # get IV
        # auto mode makes fresh IV
        if self._auto_iv_var.get():
            iv = generate_random_iv()

            # show generated IV in box
            self._iv_entry.delete(0, tk.END)
            self._iv_entry.insert(0, iv.hex())

            return iv

        # manual IV mode
        return validate_iv_or_raise(self._iv_entry.get())

    def _get_ad(self) -> bytes:
        # read AD box
        # AD can be empty
        raw = self._ad_entry.get().strip()

        if not raw:
            return b""

        # hex AD mode
        if self._ad_mode_var.get() == "Hex":
            if not is_valid_hex(raw):
                raise ValueError("Associated data is not a valid hex string.")
            return hex_to_bytes(raw)

        # text AD mode
        return raw.encode("utf-8")

    def _update_state_display(self, result: dict):
        # refresh section 4
        # result has state hex strings
        # if not found, show empty
        _set_text(self._load_nfsr, result.get("loaded_nfsr_hex", ""))
        _set_text(self._load_lfsr, result.get("loaded_lfsr_hex", ""))
        _set_text(self._init_nfsr, result.get("init_nfsr_hex", ""))
        _set_text(self._init_lfsr, result.get("init_lfsr_hex", ""))

    def _plaintext_bytes_from_manual(self) -> bytes:
        # read manual input box
        raw = self._manual_input.get("1.0", tk.END).rstrip("\n")

        # hex mode
        if self._enc_mode_var.get() == "HEX":
            if not is_valid_hex(raw):
                raise ValueError("Manual plaintext input is not a valid hex string.")
            return hex_to_bytes(raw)

        # normal text mode
        return raw.encode("utf-8")

    def _generate_key(self):
        # make new key
        k = generate_random_key()

        # put key into key box
        self._key_entry.delete(0, tk.END)
        self._key_entry.insert(0, k.hex())

        # tell user
        self._status(f"Generated new 128-bit key: {k.hex()}")

    def _wrap_and_save(self):
        # wrap key and save .key
        # password and AD are used here
        try:
            grain_key = self._get_key()
            password = self._pw_entry.get()

            # no password, no wrap
            if not password:
                raise ValueError("Please enter a wrapping password.")

            # get AD bytes
            ad = self._get_ad()

            # ask where to save
            filepath = filedialog.asksaveasfilename(
                title="Save .key File",
                defaultextension=".key",
                filetypes=[("Key files", "*.key"), ("All files", "*.*")],
            )

            if not filepath:
                return

            # make salt and AES nonce
            salt = generate_random_salt()
            aes_nonce = generate_random_aes_nonce()

            # wrap the Grain key
            result = wrap_key(grain_key, password, ad, salt, aes_nonce)

            # save JSON .key file
            save_key_file(result, filepath)

            # show derived key
            _set_text(self._kwrap_text, result["k_wrap_hex"])

            # bottom message
            self._status(
                f"Key wrapped & saved → {os.path.basename(filepath)}  "
                f"(K_wrap: {result['k_wrap_hex'][:16]}…)"
            )

        except Exception as exc:
            messagebox.showerror("Key Wrap Error", str(exc))
            self._status(str(exc), error=True)

    def _load_key_file(self):
        # load .key file
        # unwrap it with password and AD
        try:
            filepath = filedialog.askopenfilename(
                title="Load .key File",
                filetypes=[("Key files", "*.key"), ("All files", "*.*")],
            )

            if not filepath:
                return

            # read wrapped key file
            wrapped = load_key_file(filepath)

            # ask password
            password = simpledialog.askstring(
                "Password", "Enter wrapping password:", show="•", parent=self,
            )

            if password is None:
                return

            # AD must match when unwrapping
            ad = self._get_ad()

            # unwrap real Grain key
            grain_key = unwrap_key(wrapped, password, ad)

            # put recovered key into key box
            self._key_entry.delete(0, tk.END)
            self._key_entry.insert(0, grain_key.hex())

            self._status(f"Key loaded & unwrapped from {os.path.basename(filepath)}")

        except Exception as exc:
            messagebox.showerror("Key Unwrap Error", str(exc))
            self._status(str(exc), error=True)

    def _generate_iv(self):
        # make new IV
        iv = generate_random_iv()

        # put IV in box
        self._iv_entry.delete(0, tk.END)
        self._iv_entry.insert(0, iv.hex())

        # tell user
        self._status(f"Generated new 96-bit IV: {iv.hex()}")

    def _do_encrypt(self, plaintext_bytes: bytes):
        # get key first
        key_bytes = self._get_key()

        # get IV
        # auto mode may create fresh one here
        iv_bytes = self._get_iv()

        # real encryption
        result = self._cipher.encrypt_bytes(key_bytes, iv_bytes, plaintext_bytes)

        # remember result
        # save .enc needs it
        self._last_enc_result = result
        self._last_enc_result["iv_bytes"] = iv_bytes

        # IV + ciphertext
        # this is the self-contained output
        prepended = iv_bytes.hex() + result["ciphertext_hex"]

        # show ciphertext
        _set_text(self._ct_output, prepended)

        # show internal states
        self._update_state_display(result)

        # bottom message
        self._status(
            f"Encrypted {len(plaintext_bytes)} byte(s).  "
            f"IV: {iv_bytes.hex()}  |  CT: {result['ciphertext_hex'][:24]}…"
        )

    def _do_decrypt(self, iv_bytes: bytes, ciphertext_bytes: bytes):
        # get key first
        key_bytes = self._get_key()

        # real decryption
        result = self._cipher.decrypt_bytes(key_bytes, iv_bytes, ciphertext_bytes)

        # remember result
        # save .dec needs it
        self._last_dec_result = result

        # show plaintext text
        _set_text(self._pt_ascii, result["plaintext_text"])

        # show plaintext hex
        _set_text(self._pt_hex, result["plaintext_hex"])

        # show internal states
        self._update_state_display(result)

        # bottom message
        self._status(
            f"Decrypted {len(ciphertext_bytes)} byte(s).  "
            f"Plaintext (first 40 chars): {result['plaintext_text'][:40]}"
        )

    def _load_plaintext_file(self):
        # load normal plaintext file
        filepath = filedialog.askopenfilename(
            title="Select Plaintext File",
            filetypes=[("Text files", "*.txt"), ("All files", "*.*")],
        )

        if not filepath:
            return

        try:
            # read file bytes
            data = read_plaintext_file(filepath)

            # put file text into manual box
            self._manual_input.configure(state="normal")
            self._manual_input.delete("1.0", tk.END)
            self._manual_input.insert(tk.END, data.decode("utf-8", errors="replace"))

            # plaintext file is shown as ASCII
            self._enc_mode_var.set("ASCII")

            self._status(f"Loaded plaintext from {os.path.basename(filepath)} ({len(data)} bytes)")

        except Exception as exc:
            messagebox.showerror("File Error", str(exc))

    def _load_enc_file(self):
        # load .enc file
        # file format is IV + ciphertext
        filepath = filedialog.askopenfilename(
            title="Select .enc File",
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")],
        )

        if not filepath:
            return

        try:
            # split IV and ciphertext
            iv_bytes, ct_bytes = load_enc_file(filepath)

            # put combined hex into manual box
            combined = iv_bytes.hex() + ct_bytes.hex()

            self._manual_input.configure(state="normal")
            self._manual_input.delete("1.0", tk.END)
            self._manual_input.insert(tk.END, combined)

            # decryption input is hex
            self._dec_mode_var.set("HEX")

            # also show in output box
            _set_text(self._ct_output, combined)

            self._status(
                f"Loaded .enc from {os.path.basename(filepath)}  "
                f"(IV: {iv_bytes.hex()}, CT: {len(ct_bytes)} bytes)"
            )

        except Exception as exc:
            messagebox.showerror("File Error", str(exc))

    def _encrypt_file(self):
        # encrypt what is in manual input box
        try:
            pt_bytes = self._plaintext_bytes_from_manual()
            self._do_encrypt(pt_bytes)

        except Exception as exc:
            messagebox.showerror("Encryption Error", str(exc))
            self._status(str(exc), error=True)

    def _decrypt_file(self):
        # decrypt hex from manual box
        # first 12 bytes is IV
        try:
            raw = self._manual_input.get("1.0", tk.END).strip()

            # need valid hex
            # need at least IV plus 1 byte ciphertext
            if not is_valid_hex(raw) or len(sanitize_hex(raw)) < 26:
                raise ValueError(
                    "Expected HEX string ≥ 26 chars (24 for IV + ≥2 for CT)."
                )

            # convert to bytes
            blob = bytes.fromhex(sanitize_hex(raw))

            # split IV and ciphertext
            iv_bytes = blob[:12]
            ct_bytes = blob[12:]

            self._do_decrypt(iv_bytes, ct_bytes)

        except Exception as exc:
            messagebox.showerror("Decryption Error", str(exc))
            self._status(str(exc), error=True)

    def _encrypt_manual(self):
        # manual encrypt button
        try:
            pt_bytes = self._plaintext_bytes_from_manual()
            self._do_encrypt(pt_bytes)

        except Exception as exc:
            messagebox.showerror("Encryption Error", str(exc))
            self._status(str(exc), error=True)

    def _decrypt_manual(self):
        # manual decrypt button
        # same as decrypt file function
        self._decrypt_file()

    def _save_enc_file(self):
        # save encrypted result
        # must encrypt something first
        if not self._last_enc_result:
            messagebox.showwarning("No Data", "No encrypted data to save yet.")
            return

        filepath = filedialog.asksaveasfilename(
            title="Save .enc File",
            defaultextension=".enc",
            filetypes=[("Encrypted files", "*.enc"), ("All files", "*.*")],
        )

        if not filepath:
            return

        try:
            # get IV and ciphertext from last encryption
            iv_bytes = self._last_enc_result["iv_bytes"]
            ct_bytes = self._last_enc_result["ciphertext_bytes"]

            # write .enc file
            save_enc_file(iv_bytes, ct_bytes, filepath)

            self._status(f"Saved .enc → {os.path.basename(filepath)}")

        except Exception as exc:
            messagebox.showerror("Save Error", str(exc))

    def _save_dec_file(self):
        # save decrypted plaintext
        # must decrypt something first
        if not self._last_dec_result:
            messagebox.showwarning("No Data", "No decrypted data to save yet.")
            return

        filepath = filedialog.asksaveasfilename(
            title="Save .dec File",
            defaultextension=".dec",
            filetypes=[("Decrypted files", "*.dec"), ("All files", "*.*")],
        )

        if not filepath:
            return

        try:
            # save plaintext bytes
            save_dec_file(self._last_dec_result["plaintext_bytes"], filepath)

            self._status(f"Saved .dec → {os.path.basename(filepath)}")

        except Exception as exc:
            messagebox.showerror("Save Error", str(exc))


def run():
    # start GUI
    app = GrainApp()
    app.mainloop()


if __name__ == "__main__":
    run()