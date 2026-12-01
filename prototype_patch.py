"""
Prototype (2009, PC) - resolution unlock + input FPS fix. See README.md.

Usage:
  python prototype_patch.py [game folder]               # apply both fixes
  python prototype_patch.py [game folder] --vram-only
  python prototype_patch.py [game folder] --input-only
  python prototype_patch.py [game folder] --restore     # restore original DLL
"""
import os
import shutil
import struct
import sys

DLL_NAME = "prototypeenginef.dll"
BACKUP_SUFFIX = ".orig_backup"
DEFAULT_DIR = r"C:\Program Files (x86)\Steam\steamapps\common\Prototype"
_ = None  # wildcard byte in signatures

# ---------------------------------------------------------------- fix 1: VRAM
# Steam version: function at VA 0x10861CA0 = file offset 0x861CA0
VRAM_KNOWN_OFFSET = 0x861CA0
VRAM_SIG = [0x83, 0xEC, 0x24, 0x55, 0x56, 0x6A, 0x00, 0xFF, 0x15, _, _, _, _,
            0x85, 0xC0, 0x8D, 0x44, 0x24, 0x10, 0x50, 0x68]
VRAM_PATCH = bytes([0xB8, 0x00, 0x08, 0x00, 0x00, 0xC3])  # mov eax, 2048 ; ret

# --------------------------------------------------------------- fix 2: input
# Steam version: enumeration callback switch at VA 0x106435CD
INPUT_KNOWN_OFFSET = 0x6435CD
# movzx eax, byte [edi+24h] / add eax,-14h / cmp eax,4 / ja ?? / jmp [eax*4+table]
INPUT_SIG = [0x0F, 0xB6, 0x47, 0x24, 0x83, 0xC0, 0xEC,
             0x83, 0xF8, 0x04, 0x77, _, 0xFF, 0x24, 0x85]
# same place after patching: jmp cave / nop / nop / (rest unchanged)
INPUT_PATCHED_SIG = [0xE9, _, _, _, _, 0x90, 0x90,
                     0x83, 0xF8, 0x04, 0x77, _, 0xFF, 0x24, 0x85]
INPUT_SITE_LEN = 7
# "return DIENUM_CONTINUE" epilogue of the callback: mov eax,1 / pop edi / pop esi / pop ebp / ret 8
CONTINUE_EPILOGUE = bytes([0xB8, 0x01, 0x00, 0x00, 0x00, 0x5F, 0x5E, 0x5D, 0xC2, 0x08, 0x00])
CAVE_HEAD = bytes([0x0F, 0xB6, 0x47, 0x24, 0x83, 0xF8, 0x12])
CAVE_MIN_RUN = 40     # minimum run of int3 padding to use as a code cave
CAVE_PAD = 8          # int3 bytes left untouched before our code


def build_cave(cave_va, back_va, skip_va):
    """27 bytes of position-independent code (relative jumps only)."""
    code = bytearray()
    code += bytes([0x0F, 0xB6, 0x47, 0x24])          # movzx eax, byte [edi+24h]  ; device type
    code += bytes([0x83, 0xF8, 0x12])                # cmp eax, 12h
    code += bytes([0x72, 0x0D])                      # jb  skip                    ; < mouse
    code += bytes([0x83, 0xF8, 0x18])                # cmp eax, 18h
    code += bytes([0x77, 0x08])                      # ja  skip                    ; > 1st-person ctrl
    code += bytes([0x83, 0xC0, 0xEC])                # add eax, -14h               ; original instruction
    code += b"\xE9" + struct.pack("<i", back_va - (cave_va + len(code) + 5))  # jmp back
    code += b"\xE9" + struct.pack("<i", skip_va - (cave_va + len(code) + 5))  # skip: jmp continue
    assert len(code) == 27
    return bytes(code)


# ------------------------------------------------------------------ PE helpers
class PE:
    def __init__(self, data):
        if data[:2] != b"MZ":
            raise ValueError("not a PE file")
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe:pe + 4] != b"PE\0\0" or struct.unpack_from("<H", data, pe + 4)[0] != 0x14C:
            raise ValueError("not a 32-bit x86 PE file")
        nsec = struct.unpack_from("<H", data, pe + 6)[0]
        optsize = struct.unpack_from("<H", data, pe + 20)[0]
        opt = pe + 24
        self.image_base = struct.unpack_from("<I", data, opt + 28)[0]
        self.sections = []
        for i in range(nsec):
            s = opt + optsize + 40 * i
            vsize, va, rawsize, raw = struct.unpack_from("<IIII", data, s + 8)
            chars = struct.unpack_from("<I", data, s + 36)[0]
            self.sections.append((va, vsize, raw, rawsize, chars))
        rel_rva, rel_size = struct.unpack_from("<II", data, opt + 96 + 8 * 5)
        self.relocs = set()
        pos = self.rva2off(rel_rva) if rel_rva else None
        end = pos + rel_size if pos is not None else 0
        while pos is not None and pos + 8 <= end:
            page, size = struct.unpack_from("<II", data, pos)
            if size < 8:
                break
            for k in range((size - 8) // 2):
                e = struct.unpack_from("<H", data, pos + 8 + 2 * k)[0]
                if e >> 12 == 3:  # IMAGE_REL_BASED_HIGHLOW
                    self.relocs.add(page + (e & 0xFFF))
            pos += size

    def rva2off(self, rva):
        for va, vsize, raw, rawsize, _c in self.sections:
            if va <= rva < va + max(vsize, rawsize):
                return raw + (rva - va)
        return None

    def off2va(self, off):
        for va, _vs, raw, rawsize, _c in self.sections:
            if raw <= off < raw + rawsize:
                return self.image_base + va + (off - raw)
        return None

    def code_ranges(self):
        return [(raw, raw + rawsize) for _va, _vs, raw, rawsize, c in self.sections if c & 0x20000000]

    def has_reloc(self, off, length):
        va = self.off2va(off)
        rva = va - self.image_base
        return any(r in self.relocs for r in range(rva - 3, rva + length))


def matches(data, pos, sig):
    if pos < 0 or pos + len(sig) > len(data):
        return False
    return all(b is None or data[pos + i] == b for i, b in enumerate(sig))


def find_unique(data, pe, sig, known_offset):
    if matches(data, known_offset, sig):
        return known_offset
    head = bytes(sig[:sig.index(None)] if None in sig else sig)
    hits = []
    for start, end in pe.code_ranges():
        pos = data.find(head, start, end)
        while pos != -1:
            if matches(data, pos, sig):
                hits.append(pos)
            pos = data.find(head, pos + 1, end)
    return hits[0] if len(hits) == 1 else None


def rel32_target(data, pe, off):
    """VA target of an E9 rel32 jump located at file offset off."""
    return pe.off2va(off) + 5 + struct.unpack_from("<i", data, off + 1)[0]


# ---------------------------------------------------------------------- fixes
def apply_vram(data, pe):
    if data[VRAM_KNOWN_OFFSET:VRAM_KNOWN_OFFSET + len(VRAM_PATCH)] == VRAM_PATCH:
        return "VRAM fix: already applied."
    pos = find_unique(data, pe, VRAM_SIG, VRAM_KNOWN_OFFSET)
    if pos is None:
        return "VRAM fix: function not found (unsupported version) - skipped."
    data[pos:pos + len(VRAM_PATCH)] = VRAM_PATCH
    return f"VRAM fix: applied at file offset 0x{pos:X} (VRAM reported as 2048 MB)."


def find_cave(data, pe, size):
    for start, end in pe.code_ranges():
        pos = data.find(b"\xCC" * CAVE_MIN_RUN, start, end)
        while pos != -1:
            run_end = pos
            while run_end < end and data[run_end] == 0xCC:
                run_end += 1
            cave = pos + CAVE_PAD
            if cave + size + 4 <= run_end and not pe.has_reloc(pos, run_end - pos):
                return cave
            pos = data.find(b"\xCC" * CAVE_MIN_RUN, run_end, end)
    return None


def apply_input(data, pe):
    # already patched?
    pos = find_unique(data, pe, INPUT_PATCHED_SIG, INPUT_KNOWN_OFFSET)
    if pos is not None:
        cave_off = pe.rva2off(rel32_target(data, pe, pos) - pe.image_base)
        if cave_off is not None and data[cave_off:cave_off + len(CAVE_HEAD)] == CAVE_HEAD:
            return "Input fix: already applied."

    site = find_unique(data, pe, INPUT_SIG, INPUT_KNOWN_OFFSET)
    if site is None:
        return "Input fix: enumeration callback not found (unsupported version) - skipped."
    if pe.has_reloc(site, INPUT_SITE_LEN):
        return "Input fix: unexpected relocation at patch site - skipped."

    epi = data.find(CONTINUE_EPILOGUE, site, site + 0x200)
    if epi == -1:
        return "Input fix: callback epilogue not found - skipped."

    cave = find_cave(data, pe, 27)
    if cave is None:
        return "Input fix: no free code cave found - skipped."

    site_va, cave_va = pe.off2va(site), pe.off2va(cave)
    code = build_cave(cave_va, site_va + INPUT_SITE_LEN, pe.off2va(epi))
    data[cave:cave + len(code)] = code
    data[site:site + INPUT_SITE_LEN] = (b"\xE9" + struct.pack("<i", cave_va - (site_va + 5)) + b"\x90\x90")
    return (f"Input fix: applied at file offset 0x{site:X}, code cave at 0x{cave:X} "
            f"(only mouse/keyboard/gamepad devices are used now).")


# ------------------------------------------------------------------------ CLI
def patch(game_dir, do_vram, do_input):
    dll = os.path.join(game_dir, DLL_NAME)
    if not os.path.isfile(dll):
        sys.exit(f"Not found: {dll}\n"
                 "If the game is installed elsewhere, pass its folder as an argument, e.g.:\n"
                 "  python prototype_patch.py \"D:\\SteamLibrary\\steamapps\\common\\Prototype\"")
    original = open(dll, "rb").read()
    data = bytearray(original)
    try:
        pe = PE(data)
    except ValueError as e:
        sys.exit(f"{DLL_NAME}: {e} - nothing changed.")

    if do_vram:
        print(apply_vram(data, pe))
    if do_input:
        print(apply_input(data, pe))

    if bytes(data) == original:
        print("No changes written.")
        return
    backup = dll + BACKUP_SUFFIX
    if not os.path.exists(backup):
        shutil.copy2(dll, backup)
        print(f"Backup created: {backup}")
    open(dll, "wb").write(data)
    print("Saved.")


def restore(game_dir):
    dll = os.path.join(game_dir, DLL_NAME)
    backup = dll + BACKUP_SUFFIX
    if not os.path.isfile(backup):
        sys.exit(f"No backup found: {backup}\n(You can also use Steam -> Verify integrity of game files.)")
    shutil.copy2(backup, dll)
    print(f"Restored original {DLL_NAME} from backup.")


def main():
    flags = {a for a in sys.argv[1:] if a.startswith("--")}
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    unknown = flags - {"--restore", "--vram-only", "--input-only"}
    if unknown or {"--vram-only", "--input-only"} <= flags:
        sys.exit(__doc__)
    game_dir = args[0] if args else (os.getcwd() if os.path.isfile(DLL_NAME) else DEFAULT_DIR)
    if "--restore" in flags:
        restore(game_dir)
    else:
        patch(game_dir,
              do_vram="--input-only" not in flags,
              do_input="--vram-only" not in flags)


if __name__ == "__main__":
    main()
