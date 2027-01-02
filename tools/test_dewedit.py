#!/usr/bin/env python3
"""Comprehensive verification, 5,000+ randomized edit-script fuzzing, and real Linux PTY
test suite for `dewedit` (`tools/test_dewedit.py`)."""

from __future__ import annotations

import fcntl
import os
import pathlib
import pty
import random
import select
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
DEWEDIT = pathlib.Path(os.environ.get("DEWEDIT_BIN", str(ROOT / "build" / "dewedit" / "dewedit"))).resolve()


# ============================================================================
# Reference Python Oracle matching DewEdit's Document Engine Semantics
# ============================================================================
def py_utf8_is_cont(b: int) -> bool:
    return (b & 0xC0) == 0x80


def py_utf8_decode(buf: bytes | bytearray, pos: int) -> tuple[int, int]:
    n = len(buf)
    if pos >= n:
        return 0, 0
    b0 = buf[pos]
    if b0 < 0x80:
        return b0, 1
    rem = n - pos
    if 0xC2 <= b0 <= 0xDF and rem >= 2:
        b1 = buf[pos + 1]
        if py_utf8_is_cont(b1):
            return ((b0 & 0x1F) << 6) | (b1 & 0x3F), 2
    elif 0xE0 <= b0 <= 0xEF and rem >= 3:
        b1, b2 = buf[pos + 1], buf[pos + 2]
        b1_ok = (0xA0 <= b1 <= 0xBF) if b0 == 0xE0 else ((0x80 <= b1 <= 0x9F) if b0 == 0xED else py_utf8_is_cont(b1))
        if b1_ok and py_utf8_is_cont(b2):
            return ((b0 & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F), 3
    elif 0xF0 <= b0 <= 0xF4 and rem >= 4:
        b1, b2, b3 = buf[pos + 1], buf[pos + 2], buf[pos + 3]
        b1_ok = (0x90 <= b1 <= 0xBF) if b0 == 0xF0 else ((0x80 <= b1 <= 0x8F) if b0 == 0xF4 else py_utf8_is_cont(b1))
        if b1_ok and py_utf8_is_cont(b2) and py_utf8_is_cont(b3):
            return ((b0 & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F), 4
    return 0xFFFD, 1


def py_wcwidth(cp: int) -> int:
    if 0x20 <= cp < 0x7F:
        return 1
    if cp < 0x20 or 0x7F <= cp <= 0x9F:
        return 0
    if cp == 0x00AD:
        return 1
    if (
        (0x0300 <= cp <= 0x036F)
        or (0x0483 <= cp <= 0x0489)
        or (0x0591 <= cp <= 0x05BD)
        or cp == 0x05BF
        or (0x0610 <= cp <= 0x061A)
        or (0x064B <= cp <= 0x065F)
        or cp == 0x0670
        or (0x1AB0 <= cp <= 0x1AFF)
        or (0x1DC0 <= cp <= 0x1DFF)
        or (0x200B <= cp <= 0x200F)
        or (0x202A <= cp <= 0x202E)
        or (0x2060 <= cp <= 0x206F)
        or (0x20D0 <= cp <= 0x20FF)
        or (0xFE00 <= cp <= 0xFE0F)
        or (0xFE20 <= cp <= 0xFE2F)
        or cp == 0xFEFF
        or (0xE0100 <= cp <= 0xE01EF)
    ):
        return 0
    if (
        (0x1100 <= cp <= 0x115F)
        or cp in (0x2329, 0x232A)
        or (0x2E80 <= cp <= 0x303E)
        or (0x3040 <= cp <= 0xA4CF)
        or (0xAC00 <= cp <= 0xD7A3)
        or (0xF900 <= cp <= 0xFAFF)
        or (0xFE10 <= cp <= 0xFE19)
        or (0xFE30 <= cp <= 0xFE6F)
        or (0xFF00 <= cp <= 0xFF60)
        or (0xFFE0 <= cp <= 0xFFE6)
        or (0x1F300 <= cp <= 0x1F9FF)
        or (0x1FA00 <= cp <= 0x1FAFF)
        or (0x20000 <= cp <= 0x3FFFD)
    ):
        return 2
    return 1


def py_display_width(cp: int, col: int, tw: int = 4) -> int:
    if cp == 9:
        return tw - (col % tw)
    if cp < 0x20 or cp == 0x7F:
        return 2
    return py_wcwidth(cp)


def py_ascii_lower(data: bytes) -> bytes:
    return bytes((b | 32) if (65 <= b <= 90) else b for b in data)


class OracleBuffer:
    def __init__(self, tab_width: int = 4) -> None:
        self.tw = tab_width
        self.reset()

    def reset(self) -> None:
        self.buf = bytearray()
        self.cursor = 0
        self.desired_col = 0
        self.killbuf = b""
        # Each op: (kind: 'I'|'D', gid, pos, data: bytes, cur_before, cur_after)
        self.uops: list[tuple[str, int, int, bytes, int, int]] = []
        self.ucur = 0
        self.clean_cur: int | None = 0
        self.next_gid = 1
        self.group_lock = 0

    def line_starts(self) -> list[int]:
        starts = [0]
        idx = 0
        while True:
            pos = self.buf.find(b"\n", idx)
            if pos == -1:
                break
            starts.append(pos + 1)
            idx = pos + 1
        return starts

    def offset_to_line(self, pos: int) -> int:
        starts = self.line_starts()
        lo, hi = 0, len(starts) - 1
        while lo < hi:
            mid = lo + (hi - lo + 1) // 2
            if starts[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    def line_bounds(self, line: int) -> tuple[int, int, int]:
        starts = self.line_starts()
        ls = starts[line]
        if line + 1 < len(starts):
            le = starts[line + 1] - 1
            if le > ls and self.buf[le - 1] == 0x0D:
                le -= 1
            return ls, le, starts[line + 1]
        return ls, len(self.buf), len(self.buf)

    def visual_col(self, line: int, target_off: int) -> int:
        ls, le, _ = self.line_bounds(line)
        lim = min(target_off, le)
        if lim <= ls:
            return 0
        s = self.buf[ls:lim]
        i = 0
        vcol = 0
        while i < len(s):
            cp, step = py_utf8_decode(s, i)
            vcol += py_display_width(cp, vcol, self.tw)
            i += max(1, step)
        return vcol

    def offset_for_visual_col(self, line: int, want: int) -> int:
        ls, le, _ = self.line_bounds(line)
        if le <= ls or want == 0:
            return ls
        s = self.buf[ls:le]
        i = 0
        vcol = 0
        while i < len(s):
            if vcol >= want:
                return ls + i
            cp, step = py_utf8_decode(s, i)
            w = py_display_width(cp, vcol, self.tw)
            if vcol + w > want:
                return ls + i
            vcol += w
            i += max(1, step)
        return le

    def prev_char(self, pos: int) -> int:
        if pos == 0:
            return 0
        if pos >= 2 and self.buf[pos - 1] == 0x0A and self.buf[pos - 2] == 0x0D:
            return pos - 2
        win = min(4, pos)
        start = pos - win
        sub = self.buf[start:pos]
        p = win - 1
        steps = 0
        while p > 0 and steps < 3 and py_utf8_is_cont(sub[p]):
            p -= 1
            steps += 1
        _, dlen = py_utf8_decode(sub, p)
        return start + p if p + dlen == win else pos - 1

    def next_char(self, pos: int) -> int:
        if pos >= len(self.buf):
            return len(self.buf)
        if len(self.buf) - pos >= 2 and self.buf[pos] == 0x0D and self.buf[pos + 1] == 0x0A:
            return pos + 2
        win = min(4, len(self.buf) - pos)
        sub = self.buf[pos : pos + win]
        _, step = py_utf8_decode(sub, 0)
        return min(len(self.buf), pos + max(1, step))

    def snap_utf8_boundary(self, ls: int, le: int, pos: int) -> int:
        if pos <= ls or pos >= le:
            return pos
        if not py_utf8_is_cont(self.buf[pos]):
            return pos
        p = pos
        back = 0
        while p > ls and back < 3:
            p -= 1
            back += 1
            if not py_utf8_is_cont(self.buf[p]):
                break
        win = min(4, le - p)
        _, clen = py_utf8_decode(self.buf[p : p + win], 0)
        return p if p + clen > pos else pos

    def _push_undo(self, kind: str, pos: int, data: bytes, cb: int, ca: int) -> None:
        if self.clean_cur is not None and self.ucur < self.clean_cur:
            self.clean_cur = None
        del self.uops[self.ucur :]
        gid = self.next_gid
        self.uops.append((kind, gid, pos, data, cb, ca))
        self.ucur += 1
        if self.group_lock == 0:
            self.next_gid += 1

    def begin_group(self) -> None:
        if self.group_lock == 0:
            self.next_gid += 1
        self.group_lock += 1

    def end_group(self) -> None:
        if self.group_lock > 0:
            self.group_lock -= 1
            if self.group_lock == 0:
                self.next_gid += 1

    def insert_bytes(self, pos: int, data: bytes) -> None:
        if not data:
            return
        pos = min(pos, len(self.buf))
        cb = self.cursor
        self.buf[pos:pos] = data
        ca = pos + len(data)
        self._push_undo("I", pos, data, cb, ca)
        self.cursor = ca

    def insert_at_cursor(self, data: bytes) -> None:
        if not data:
            return
        self.insert_bytes(self.cursor, data)
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def delete_range(self, pos: int, length: int) -> bool:
        if pos >= len(self.buf) or length == 0:
            return False
        length = min(length, len(self.buf) - pos)
        cb = self.cursor
        deleted = bytes(self.buf[pos : pos + length])
        del self.buf[pos : pos + length]
        self._push_undo("D", pos, deleted, cb, pos)
        self.cursor = pos
        return True

    def backspace(self) -> None:
        if self.cursor == 0:
            return
        prev = self.prev_char(self.cursor)
        if self.delete_range(prev, self.cursor - prev):
            self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def delete_fwd(self) -> None:
        if self.cursor >= len(self.buf):
            return
        nxt = self.next_char(self.cursor)
        if self.delete_range(self.cursor, max(1, nxt - self.cursor)):
            self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def newline(self, auto_indent: bool) -> None:
        if not auto_indent:
            self.insert_at_cursor(b"\n")
            return
        line = self.offset_to_line(self.cursor)
        ls, _, _ = self.line_bounds(line)
        ind = 0
        max_ind = min(256, max(0, self.cursor - ls))
        while ind < max_ind and self.buf[ls + ind] in (32, 9):
            ind += 1
        self.insert_at_cursor(b"\n" + bytes(self.buf[ls : ls + ind]))

    def cut_line(self) -> None:
        line = self.offset_to_line(self.cursor)
        ls, _, le_incl = self.line_bounds(line)
        if le_incl == ls:
            self.killbuf = b""
            return
        self.killbuf = bytes(self.buf[ls:le_incl])
        self.delete_range(ls, le_incl - ls)
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def kill_to_eol(self) -> None:
        if self.cursor >= len(self.buf):
            return
        line = self.offset_to_line(self.cursor)
        _, le, _ = self.line_bounds(line)
        if self.cursor < le:
            dlen = le - self.cursor
        elif self.cursor + 1 < len(self.buf) and self.buf[self.cursor] == 0x0D and self.buf[self.cursor + 1] == 0x0A:
            dlen = 2
        else:
            dlen = 1
        self.killbuf = bytes(self.buf[self.cursor : self.cursor + dlen])
        self.delete_range(self.cursor, dlen)
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def paste(self) -> None:
        if self.killbuf:
            self.insert_at_cursor(self.killbuf)

    def undo(self) -> None:
        if self.ucur == 0:
            return
        gid = self.uops[self.ucur - 1][1]
        while self.ucur > 0 and self.uops[self.ucur - 1][1] == gid:
            kind, _, pos, data, cb, _ = self.uops[self.ucur - 1]
            if kind == "I":
                del self.buf[pos : pos + len(data)]
            else:
                self.buf[pos:pos] = data
            self.cursor = cb
            self.ucur -= 1
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def redo(self) -> None:
        if self.ucur >= len(self.uops):
            return
        gid = self.uops[self.ucur][1]
        while self.ucur < len(self.uops) and self.uops[self.ucur][1] == gid:
            kind, _, pos, data, _, ca = self.uops[self.ucur]
            if kind == "I":
                self.buf[pos:pos] = data
            else:
                del self.buf[pos : pos + len(data)]
            self.cursor = ca
            self.ucur += 1
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def move_left(self) -> None:
        if self.cursor > 0:
            self.cursor = self.prev_char(self.cursor)
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def move_right(self) -> None:
        if self.cursor < len(self.buf):
            self.cursor = self.next_char(self.cursor)
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)

    def move_up(self) -> None:
        line = self.offset_to_line(self.cursor)
        if line == 0:
            self.cursor = 0
            self.desired_col = 0
            return
        self.cursor = self.offset_for_visual_col(line - 1, self.desired_col)

    def move_down(self) -> None:
        line = self.offset_to_line(self.cursor)
        starts = self.line_starts()
        if line + 1 >= len(starts):
            self.cursor = len(self.buf)
            self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)
            return
        self.cursor = self.offset_for_visual_col(line + 1, self.desired_col)

    def move_home(self) -> None:
        line = self.offset_to_line(self.cursor)
        ls, _, _ = self.line_bounds(line)
        self.cursor = ls
        self.desired_col = 0

    def move_end(self) -> None:
        line = self.offset_to_line(self.cursor)
        _, le, _ = self.line_bounds(line)
        self.cursor = le
        self.desired_col = self.visual_col(line, le)

    def move_pgup(self, n: int) -> None:
        line = self.offset_to_line(self.cursor)
        tgt = max(0, line - max(1, n))
        self.cursor = self.offset_for_visual_col(tgt, self.desired_col)

    def move_pgdn(self, n: int) -> None:
        line = self.offset_to_line(self.cursor)
        starts = self.line_starts()
        tgt = min(len(starts) - 1, line + max(1, n))
        self.cursor = self.offset_for_visual_col(tgt, self.desired_col)

    def goto(self, l1: int, c1: int) -> None:
        starts = self.line_starts()
        l0 = 0 if l1 <= 1 else min(len(starts) - 1, l1 - 1)
        ls, le, _ = self.line_bounds(l0)
        c0 = 0 if c1 <= 1 else c1 - 1
        raw_pos = min(le, ls + c0)
        self.cursor = self.snap_utf8_boundary(ls, le, raw_pos)
        self.desired_col = self.visual_col(l0, self.cursor)

    def find_fwd(self, needle: bytes, ci: bool) -> int | None:
        if not needle or len(needle) > len(self.buf):
            return None
        hay = py_ascii_lower(bytes(self.buf)) if ci else bytes(self.buf)
        nd = py_ascii_lower(needle) if ci else needle
        m = hay.find(nd, self.cursor)
        if m == -1 and self.cursor > 0:
            m = hay.find(nd, 0)
        if m == -1:
            return None
        self.cursor = m
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)
        return m

    def find_bwd(self, needle: bytes, ci: bool) -> int | None:
        if not needle or len(needle) > len(self.buf):
            return None
        hay = py_ascii_lower(bytes(self.buf)) if ci else bytes(self.buf)
        nd = py_ascii_lower(needle) if ci else needle
        end_excl = min(len(hay), self.cursor + len(nd))
        m = hay.rfind(nd, 0, end_excl)
        if m == -1:
            m = hay.rfind(nd)
        if m == -1:
            return None
        self.cursor = m
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)
        return m

    def count_matches(self, needle: bytes, ci: bool) -> int:
        if not needle or len(needle) > len(self.buf):
            return 0
        hay = py_ascii_lower(bytes(self.buf)) if ci else bytes(self.buf)
        nd = py_ascii_lower(needle) if ci else needle
        return hay.count(nd)

    def replace_one(self, needle: bytes, repl: bytes) -> int:
        if not needle or len(needle) > len(self.buf):
            return 0
        hay = bytes(self.buf)
        m = hay.find(needle, self.cursor)
        if m == -1 and self.cursor > 0:
            m = hay.find(needle, 0)
        if m == -1:
            return 0
        self.begin_group()
        self.delete_range(m, len(needle))
        if repl:
            self.insert_bytes(m, repl)
        self.end_group()
        self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)
        return 1

    def replace_all(self, needle: bytes, repl: bytes) -> int:
        if not needle or len(needle) > len(self.buf):
            return 0
        pos = 0
        cnt = 0
        self.begin_group()
        while pos <= len(self.buf) - len(needle):
            m = self.buf.find(needle, pos)
            if m == -1:
                break
            self.delete_range(m, len(needle))
            if repl:
                self.insert_bytes(m, repl)
            cnt += 1
            pos = m + len(repl)
        self.end_group()
        if cnt > 0:
            self.desired_col = self.visual_col(self.offset_to_line(self.cursor), self.cursor)
        return cnt

    def state_str(self) -> str:
        starts = self.line_starts()
        line0 = self.offset_to_line(self.cursor)
        col0 = self.cursor - starts[line0]
        mod = 1 if self.ucur != self.clean_cur else 0
        return (
            f"STATE len={len(self.buf)} lines={len(starts)} cur={self.cursor} "
            f"line={line0} col={col0} mod={mod} undo={self.ucur}/{len(self.uops)}"
        )


# ============================================================================
# Part 1: 5,200 Randomized Edit-Script Fuzzing Iterations + Dynamic Growth
# ============================================================================
def run_randomized_fuzzing(sessions: int = 104, ops_per_session: int = 50) -> int:
    rng = random.Random(0xDE0ED17)
    oracle = OracleBuffer(tab_width=4)

    snippets = [
        b"a", b"Z", b"hello", b"DewOS", b"foo_bar", b"  indented",
        b"\t", b"\n", b"\r\n", b"\n\v\n\v", b"\x00", b"\x00\x01\x00\x01",
        "café".encode("utf-8"),
        "日本語".encode("utf-8"),
        "e\u0301".encode("utf-8"),
        "😀".encode("utf-8"),
        b"line1\nline2\nline3",
        b"AaBbCcDdEeFfGgHhIiJjKkLlMmNnOoPpQqRrSsTtUuVvWwXxYyZz0123456789",
        bytes([0x80, 0xFF, 0x7F, 0x0A, 0x0B, 0x00, 0xFE]),
    ]
    needles = [b"a", b"he", b"foo", b"DEW", b"\n", b"\x00", "日".encode("utf-8"), b"line", b"ZZZ"]

    cmds: list[str] = []
    expected: list[str] = []
    total_iters = 0

    with tempfile.TemporaryDirectory() as td:
        save_path = pathlib.Path(td) / "fuzz_saved.bin"
        expected_saved_snapshots: list[tuple[int, bytes]] = []

        for s in range(sessions):
            oracle.reset()
            cmds.append("RESET")
            # Seed buffer with random initial text
            seed = b"".join(rng.choice(snippets) for _ in range(rng.randint(1, 6)))
            cmds.append(f"INS {seed.hex()}")
            oracle.insert_at_cursor(seed)

            for step in range(ops_per_session):
                total_iters += 1
                r = rng.random()
                if r < 0.24:
                    data = rng.choice(snippets)
                    cmds.append(f"INS {data.hex()}")
                    oracle.insert_at_cursor(data)
                elif r < 0.30:
                    ai = rng.choice([False, True])
                    cmds.append("NLA" if ai else "NL")
                    oracle.newline(ai)
                elif r < 0.34:
                    cmds.append("TAB")
                    oracle.insert_at_cursor(b"\t")
                elif r < 0.42:
                    cmds.append("BS")
                    oracle.backspace()
                elif r < 0.48:
                    cmds.append("DEL")
                    oracle.delete_fwd()
                elif r < 0.54:
                    mv = rng.choice(["LEFT", "RIGHT", "UP", "DOWN", "HOME", "END"])
                    cmds.append(mv)
                    getattr(oracle, f"move_{mv.lower()}")()
                elif r < 0.58:
                    n = rng.randint(1, 5)
                    if rng.random() < 0.5:
                        cmds.append(f"PGUP {n}")
                        oracle.move_pgup(n)
                    else:
                        cmds.append(f"PGDN {n}")
                        oracle.move_pgdn(n)
                elif r < 0.62:
                    l1 = rng.randint(1, max(1, len(oracle.line_starts()) + 2))
                    c1 = rng.randint(1, 15)
                    cmds.append(f"GOTO {l1} {c1}")
                    oracle.goto(l1, c1)
                elif r < 0.72:
                    cmds.append("UNDO")
                    oracle.undo()
                elif r < 0.79:
                    cmds.append("REDO")
                    oracle.redo()
                elif r < 0.83:
                    cmds.append("CUT")
                    oracle.cut_line()
                elif r < 0.86:
                    cmds.append("KILL")
                    oracle.kill_to_eol()
                elif r < 0.90:
                    cmds.append("PASTE")
                    oracle.paste()
                elif r < 0.95:
                    nd = rng.choice(needles)
                    op = rng.choice(["FIND", "FINDI", "FINDB", "FINDBI", "COUNT", "COUNTI"])
                    cmds.append(f"{op} {nd.hex()}")
                    if op in ("FIND", "FINDI"):
                        m = oracle.find_fwd(nd, op == "FINDI")
                        expected.append(f"MATCH {m}" if m is not None else "NOMATCH")
                    elif op in ("FINDB", "FINDBI"):
                        m = oracle.find_bwd(nd, op == "FINDBI")
                        expected.append(f"MATCH {m}" if m is not None else "NOMATCH")
                    else:
                        expected.append(f"COUNT {oracle.count_matches(nd, op == 'COUNTI')}")
                else:
                    nd = rng.choice(needles)
                    rp = rng.choice([b"", b"X", b"REPL_123", "中".encode("utf-8")])
                    if rng.random() < 0.5:
                        cmds.append(f"REPL {nd.hex()} {rp.hex()}")
                        expected.append(f"REPLACED {oracle.replace_one(nd, rp)}")
                    else:
                        cmds.append(f"REPLA {nd.hex()} {rp.hex()}")
                        expected.append(f"REPLACED {oracle.replace_all(nd, rp)}")

                # Check exact STATE on EVERY SINGLE iteration!
                cmds.append("STATE")
                expected.append(oracle.state_str())

                # Full byte-for-byte buffer comparison every 10 ops
                if step % 10 == 9:
                    cmds.append("DUMPHEX")
                    expected.append("HEX " + oracle.buf.hex())

            # End-of-session full byte-for-byte DUMPHEX + full Undo/Redo round-trip verification!
            snap_bytes = bytes(oracle.buf)
            # Undo all groups back to empty buffer
            n_groups = 0
            while oracle.ucur > 0:
                cmds.append("UNDO")
                oracle.undo()
                n_groups += 1
            cmds.append("DUMPHEX")
            expected.append("HEX " + oracle.buf.hex())
            # Redo exact same number of groups -> must restore exact snap_bytes!
            for _ in range(n_groups):
                cmds.append("REDO")
                oracle.redo()
            assert bytes(oracle.buf) == snap_bytes
            cmds.append("STATE")
            expected.append(oracle.state_str())
            cmds.append("DUMPHEX")
            expected.append("HEX " + oracle.buf.hex())

            if s == sessions - 1:
                cmds.append(f"SAVE {save_path}")
                oracle.clean_cur = oracle.ucur
                expected.append("SAVED 0")
                expected_saved_snapshots.append((s, bytes(oracle.buf)))

        cmds.append("QUIT")
        script_bytes = ("\n".join(cmds) + "\n").encode("ascii")

        proc = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=script_bytes,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=60,
        )
        assert proc.returncode == 0, f"Fuzz batch failed rc={proc.returncode} stderr={proc.stderr!r}"
        got_lines = proc.stdout.decode("ascii").splitlines()
        assert len(got_lines) == len(expected), (
            f"Output line count mismatch: got {len(got_lines)} vs expected {len(expected)}"
        )
        for idx, (g, e) in enumerate(zip(got_lines, expected)):
            if g != e:
                raise AssertionError(f"Fuzz mismatch at check #{idx}:\n  got:      {g[:200]}\n  expected: {e[:200]}")

        for _, want_bytes in expected_saved_snapshots:
            on_disk = save_path.read_bytes()
            assert on_disk == want_bytes, f"Saved file mismatch: {len(on_disk)} vs {len(want_bytes)}"

    return total_iters


def test_dynamic_growth_no_caps() -> None:
    """Verify gap buffer (>320 KiB), line index (>6,400 lines), and undo log (>1,600 ops) grow dynamically."""
    with tempfile.TemporaryDirectory() as td:
        out_path = pathlib.Path(td) / "grown.txt"
        lines: list[str] = []
        # 1,600 separate inserts (> DEB_INIT_UNDO_OPS=1024), 4 lines each = 6,400 lines (> DEB_INIT_LINES_CAP=4096),
        # 212 bytes each = 339,200 bytes (> 320 KiB, > DEB_INIT_BUF_CAP=65536)!
        chunk = (b"line_alpha_0123456789_beta_0123456789_gamma_01234567\n" * 4)
        assert len(chunk) * 1600 > 320 * 1024
        chunk_hex = chunk.hex()
        for _ in range(1600):
            lines.append(f"INS {chunk_hex}")
        lines.append("STATE")
        # Undo 100 ops then redo 100 ops
        for _ in range(100):
            lines.append("UNDO")
        lines.append("STATE")
        for _ in range(100):
            lines.append("REDO")
        lines.append("STATE")
        lines.append(f"SAVE {out_path}")
        lines.append("QUIT")

        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=("\n".join(lines) + "\n").encode("ascii"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
        )
        assert p.returncode == 0, f"Dynamic growth failed: {p.stderr!r}"
        out = p.stdout.decode("ascii").splitlines()
        full_len = len(chunk) * 1600
        mid_len = len(chunk) * 1500
        assert out[0].startswith(f"STATE len={full_len} lines=6401 "), out[0]
        assert out[1].startswith(f"STATE len={mid_len} lines=6001 "), out[1]
        assert out[2].startswith(f"STATE len={full_len} lines=6401 "), out[2]
        assert out[3] == "SAVED 0", out[3]
        assert out_path.read_bytes() == chunk * 1600


# ============================================================================
# Part 2: Real Linux PTY End-to-End Tests (`pty.openpty()`)
# ============================================================================
def set_pty_size(fd: int, rows: int, cols: int) -> None:
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))


class PtySession:
    def __init__(
        self,
        args: list[str],
        rows: int = 24,
        cols: int = 80,
        cwd: pathlib.Path | str | None = None,
        cmd_prefix: list[str] | None = None,
    ) -> None:
        self.master_fd, self.slave_fd = pty.openpty()
        set_pty_size(self.slave_fd, rows, cols)
        self.orig_tio = termios.tcgetattr(self.slave_fd)
        self.output = bytearray()
        cmd = [*(cmd_prefix or []), str(DEWEDIT), *args]
        self.proc = subprocess.Popen(
            cmd,
            stdin=self.slave_fd,
            stdout=self.slave_fd,
            stderr=self.slave_fd,
            cwd=str(cwd) if cwd is not None else None,
            close_fds=True,
            preexec_fn=os.setsid,
        )

    def drain(self, wait_s: float = 0.08) -> bytes:
        buf = bytearray()
        deadline = time.monotonic() + wait_s
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                break
            r, _, _ = select.select([self.master_fd], [], [], min(rem, 0.02))
            if not r:
                if buf:
                    break
                continue
            try:
                chunk = os.read(self.master_fd, 65536)
                if not chunk:
                    break
                buf.extend(chunk)
                self.output.extend(chunk)
                deadline = time.monotonic() + 0.04
            except OSError:
                break
        return bytes(buf)

    def send(self, data: bytes, wait_s: float = 0.08) -> bytes:
        os.write(self.master_fd, data)
        return self.drain(wait_s)

    def resize(self, rows: int, cols: int) -> bytes:
        set_pty_size(self.slave_fd, rows, cols)
        os.kill(self.proc.pid, signal.SIGWINCH)
        return self.drain(0.15)

    def finish(self, timeout: float = 5.0) -> tuple[int, bytes]:
        self.drain(0.12)
        rc = self.proc.wait(timeout=timeout)
        self.drain(0.05)
        after_tio = termios.tcgetattr(self.slave_fd)
        os.close(self.master_fd)
        os.close(self.slave_fd)
        assert after_tio == self.orig_tio, (
            f"Terminal termios leaked!\n  before={self.orig_tio}\n  after ={after_tio}"
        )
        return rc, bytes(self.output)


def test_pty_interactive_editing_and_save() -> None:
    with tempfile.TemporaryDirectory() as td:
        fp = pathlib.Path(td) / "demo.dew"
        sess = PtySession([str(fp)], rows=24, cols=80)
        sess.drain(0.15)

        # Type Dew code + UTF-8 + auto-indent Enter + Backspace + Delete + Undo/Redo + Cut/Paste
        sess.send(b"pub fn main() {\r")
        sess.send(b"    let s = \"caf\xc3\xa9 \xe6\x97\xa5\xe6\x9c\xac\";\r")
        # Auto-indent keeps 4 spaces!
        sess.send(b"return 0;\r")
        sess.send(b"\x7f\x7f\x7f\x7f}")  # remove 4 auto-indent spaces, type '}'
        # Undo '}' and Redo '}'
        sess.send(b"\x1a")  # Ctrl-Z
        sess.send(b"\x19")  # Ctrl-Y
        # Move up to line 3 ("    return 0;"), Cut line (Ctrl-K), Paste twice (Ctrl-U Ctrl-U), Undo second paste
        sess.send(b"\x1b[A")  # Up
        sess.send(b"\x0b")    # Ctrl-K cut line
        sess.send(b"\x15")    # Ctrl-U paste
        sess.send(b"\x15")    # Ctrl-U paste again
        sess.send(b"\x1a")    # Ctrl-Z undo extra paste
        # Move to line 1 end, insert space + 'X', then Backspace
        sess.send(b"\x1b[A\x1b[A\x1b[F X\x7f\x7f")
        # Save (Ctrl-S) and Quit (Ctrl-Q)
        sess.send(b"\x13", 0.12)
        sess.send(b"\x11", 0.12)
        rc, out = sess.finish()

        assert rc == 0, f"PTY edit exited rc={rc}"
        assert b"\x1b[?1049h" in out and b"\x1b[?1049l" in out, "Missing alternate screen enter/leave"
        assert b"\x1b[?2026h" in out and b"\x1b[?2026l" in out, "Missing synchronized output sequences"
        expected = (
            "pub fn main() {\n"
            "    let s = \"café 日本\";\n"
            "    return 0;\n"
            "}"
        ).encode("utf-8")
        assert fp.read_bytes() == expected, f"Saved file mismatch:\n{fp.read_bytes()!r}\nvs\n{expected!r}"


def test_pty_find_replace_goto_sigwinch() -> None:
    with tempfile.TemporaryDirectory() as td:
        fp = pathlib.Path(td) / "search.c"
        fp.write_bytes(b"int foo = 1;\nint bar = 2;\nint foo = 3;\nint baz = 4;\n")

        sess = PtySession([str(fp)], rows=24, cols=80)
        sess.drain(0.15)

        # Ctrl-F find "foo", Enter next, Ctrl-P prev, Esc
        sess.send(b"\x06foo", 0.10)
        sess.send(b"\r", 0.08)
        sess.send(b"\x10", 0.08)
        sess.send(b"\x1b", 0.10)  # bare ESC (disambiguated via 25ms poll)

        # Live SIGWINCH resize from 24x80 -> 40x120 mid-edit!
        resize_out = sess.resize(40, 120)
        assert len(resize_out) > 0, "Expected redraw output after SIGWINCH"

        # Ctrl-L full redraw
        sess.send(b"\x0c", 0.08)

        # Ctrl-R Replace all "foo" -> "qux" (Ctrl-A)
        sess.send(b"\x12foo\r", 0.08)
        sess.send(b"qux\x01", 0.10)

        # Ctrl-G Go to line 4:5 -> delete 'b', insert 'B'
        sess.send(b"\x074:5\r", 0.08)
        sess.send(b"\x1b[3~B", 0.08)  # Delete + 'B'

        # Ctrl-S save + Ctrl-Q quit
        sess.send(b"\x13", 0.12)
        sess.send(b"\x11", 0.12)
        rc, _ = sess.finish()
        assert rc == 0
        assert fp.read_bytes() == b"int qux = 1;\nint bar = 2;\nint qux = 3;\nint Baz = 4;\n", fp.read_bytes()


def test_pty_unsaved_guard_and_sigterm_restore() -> None:
    with tempfile.TemporaryDirectory() as td:
        fp = pathlib.Path(td) / "guard.txt"
        fp.write_bytes(b"original\n")

        # Test unsaved guard: 1st Ctrl-Q warns, Esc cancels, 2nd Ctrl-Q force-quits without saving
        sess = PtySession([str(fp)], rows=24, cols=80)
        sess.drain(0.15)
        sess.send(b"DIRTY")
        warn_out = sess.send(b"\x11", 0.12)
        assert b"Unsaved changes!" in warn_out, f"Missing unsaved warning: {warn_out!r}"
        assert sess.proc.poll() is None, "Editor quit on first Ctrl-Q despite unsaved changes!"
        sess.send(b"\x1b", 0.10)  # Cancel quit
        assert sess.proc.poll() is None
        sess.send(b"\x11", 0.10)  # First Ctrl-Q again
        sess.send(b"\x11", 0.10)  # Second Ctrl-Q force-quits!
        rc, _ = sess.finish()
        assert rc == 0
        assert fp.read_bytes() == b"original\n", "File modified despite quitting without save!"

        # Test SIGTERM mid-session cleanly restores termios!
        sess2 = PtySession([str(fp)], rows=24, cols=80)
        sess2.drain(0.15)
        os.kill(sess2.proc.pid, signal.SIGTERM)
        rc2, _ = sess2.finish()
        assert rc2 == 0, f"SIGTERM clean exit expected 0, got {rc2}"


def test_permissions_symlinks_readonly_and_save_errors() -> None:
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # 1. Atomic save preserves 0o751 permissions and leaves no temp files
        p_perm = tdir / "script.sh"
        p_perm.write_bytes(b"#!/bin/sh\necho old\n")
        os.chmod(p_perm, 0o751)
        p = subprocess.run(
            [str(DEWEDIT), "--batch", str(p_perm)],
            input=b"REPLA " + b"old".hex().encode() + b" " + b"new".hex().encode() + b"\nSAVE\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"SAVED 0" in p.stdout, p.stdout
        assert p_perm.read_bytes() == b"#!/bin/sh\necho new\n"
        assert stat.S_IMODE(p_perm.stat().st_mode) == 0o751, oct(stat.S_IMODE(p_perm.stat().st_mode))
        assert [x.name for x in tdir.iterdir()] == ["script.sh"], f"Leftover temp files: {list(tdir.iterdir())}"

        # 2. Symlink preserved on save (updates target atomically!)
        real_f = tdir / "real_target.txt"
        link_f = tdir / "symlink.txt"
        real_f.write_bytes(b"before\n")
        os.symlink("real_target.txt", link_f)
        p = subprocess.run(
            [str(DEWEDIT), "--batch", str(link_f)],
            input=b"END\nTYPE _after\nSAVE\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"SAVED 0" in p.stdout
        assert link_f.is_symlink(), "Save replaced symlink with regular file!"
        assert real_f.read_bytes() == b"before_after\n"

        # 3. Read-only mode blocks edits & saves
        p_ro = tdir / "ro.txt"
        p_ro.write_bytes(b"immutable\n")
        p = subprocess.run(
            [str(DEWEDIT), "--batch", "-R", str(p_ro)],
            input=b"TYPE HACK\nSAVE\nDUMPHEX\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0
        assert b"ERR -30" in p.stdout, p.stdout
        assert ("HEX " + b"immutable\n".hex()).encode() in p.stdout
        assert p_ro.read_bytes() == b"immutable\n"

        # 4. Failed save in read-only directory preserves original file 100% intact!
        ro_dir = tdir / "locked_dir"
        ro_dir.mkdir()
        locked_file = ro_dir / "keep_me.txt"
        locked_file.write_bytes(b"precious data\n")
        os.chmod(ro_dir, 0o555)
        try:
            p = subprocess.run(
                [str(DEWEDIT), "--batch", str(locked_file)],
                input=b"TYPE CORRUPT\nSAVE\nQUIT\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )
            assert p.returncode == 0
            assert b"ERR -13" in p.stdout, f"Expected EACCES (-13) on read-only dir: {p.stdout!r}"
            assert locked_file.read_bytes() == b"precious data\n", "Original file damaged on failed save!"
        finally:
            os.chmod(ro_dir, 0o755)

        # 5. /dev/full write error caught cleanly (ENOSPC = -28)
        if os.path.exists("/dev/full"):
            p = subprocess.run(
                [str(DEWEDIT), "--batch"],
                input=b"TYPE payload\nSAVE /dev/full\nQUIT\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )
            assert p.returncode == 0
            assert b"ERR -28" in p.stdout, f"Expected ENOSPC (-28) on /dev/full: {p.stdout!r}"


def test_cli_edge_cases_and_static_elf() -> None:
    # 1. Static ELF (0 libc / 0 NEEDED)
    re_out = subprocess.check_output(["readelf", "-d", str(DEWEDIT)], text=True)
    assert "no dynamic section" in re_out.lower() and "NEEDED" not in re_out, re_out

    # 2. --help and --version work without TTY
    assert subprocess.run([str(DEWEDIT), "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE).returncode == 0
    v = subprocess.run([str(DEWEDIT), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert v.returncode == 0 and b"dewedit" in v.stdout

    # 3. Non-TTY stdin/stdout cleanly rejected in interactive mode
    nt = subprocess.run([str(DEWEDIT)], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert nt.returncode == 1 and b"terminal" in nt.stderr

    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # 4. Directory open rejected cleanly (EISDIR)
        d_res = subprocess.run([str(DEWEDIT), "--batch", str(tdir)], input=b"QUIT\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert d_res.returncode == 1 and b"Is a directory" in d_res.stderr, d_res.stderr

        # 5. Oversized path (>= 4096 bytes) rejected cleanly with ENAMETOOLONG — NEVER silently truncated!
        long_path = "/" + ("a" * 4200)
        lp_res = subprocess.run([str(DEWEDIT), "--batch", long_path], input=b"QUIT\n", stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert lp_res.returncode == 1 and b"File name too long" in lp_res.stderr, lp_res.stderr

        # 6. +LINE:COL startup positioning, --no-color, --no-line-numbers, --tab-width=8, --syntax=dew, --
        dash_file = tdir / "-weird.dew"
        dash_file.write_bytes(b"line1\r\nline2\r\nline3_no_nl")
        c_res = subprocess.run(
            [str(DEWEDIT), "--no-color", "--no-line-numbers", "--tab-width=8", "--syntax=dew", "-c", "STATE", "+2:3", "--", str(dash_file)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert c_res.returncode == 0, c_res.stderr
        assert b"STATE len=25 lines=3 cur=9 line=1 col=2 mod=0" in c_res.stdout, c_res.stdout


def _run_prlimit(as_bytes: int, args: list[str], stdin_bytes: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["prlimit", f"--as={as_bytes}", "--", str(DEWEDIT), *args],
        input=stdin_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=15,
    )


def _find_tight_as_limit(args: list[str], ok_script: bytes, oom_script: bytes, check_oom) -> int:
    """Find a virtual-address ceiling where `ok_script` initializes cleanly and `oom_script` triggers OOM."""
    for limit_kib in range(960, 4096, 64):
        lim = limit_kib * 1024
        p_ok = _run_prlimit(lim, args, ok_script)
        if p_ok.returncode != 0:
            continue
        p_oom = _run_prlimit(lim, args, oom_script)
        if check_oom(p_oom):
            return lim
    raise AssertionError(f"Could not find tight prlimit --as ceiling for {args}")


def test_round1_p1_p2_p3_regressions() -> None:
    """Permanent regression suite covering ALL Round-1 P1, P2, and P3 review findings."""
    with tempfile.TemporaryDirectory() as td:
        tdir = pathlib.Path(td)

        # ---- P1 #1: OOM-atomic REPL and REPLA (emit ERR -12, abort with rc=1, never save corrupted data!) ----
        f_a = tdir / "a64k.txt"
        f_a_dst = tdir / "a64k_out.txt"
        f_a.write_bytes(b"a" * 65536)
        lim_repl = _find_tight_as_limit(
            ["--batch", str(f_a)],
            b"STATE\nQUIT\n",
            f"REPL 61 6262\nSAVE {f_a_dst}\nQUIT\n".encode(),
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p = _run_prlimit(lim_repl, ["--batch", str(f_a)], f"REPL 61 6262\nSAVE {f_a_dst}\nQUIT\n".encode())
        assert p.returncode == 1 and p.stdout.decode("ascii").splitlines() == ["ERR -12"], (p.returncode, p.stdout)
        assert not f_a_dst.exists(), "Trailing SAVE ran after REPL OOM!"

        p2 = _run_prlimit(lim_repl, ["--batch", str(f_a)], f"REPLA 61 6262\nSAVE {f_a_dst}\nQUIT\n".encode())
        assert p2.returncode == 1 and p2.stdout.decode("ascii").splitlines() == ["ERR -12"], (p2.returncode, p2.stdout)
        assert not f_a_dst.exists(), "Trailing SAVE ran after REPLA OOM!"

        # ---- P1 #2: Undo/edit OOM emits ERR -12 and aborts batch with rc=1 (never silently loses edits or dirty flag!) ----
        f_u = tdir / "u64k.txt"
        f_u.write_bytes(b"x" * 65536)
        f_u_out = tdir / "u64k_saved.txt"
        f_u_after = tdir / "u64k_after.txt"
        lim_undo = _find_tight_as_limit(
            ["--batch", str(f_u)],
            f"SAVE {f_u_out}\nSTATE\nQUIT\n".encode(),
            f"SAVE {f_u_out}\nNL\nSAVE {f_u_after}\nQUIT\n".encode(),
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p = _run_prlimit(lim_undo, ["--batch", str(f_u)], f"SAVE {f_u_out}\nNL\nSAVE {f_u_after}\nQUIT\n".encode())
        assert p.returncode == 1, (p.returncode, p.stdout)
        assert p.stdout.decode("ascii").splitlines() == ["SAVED 0", "ERR -12"], p.stdout
        assert not f_u_after.exists(), "Trailing SAVE ran after NL OOM!"

        # ---- P1 #3: Line index OOM emits ERR -12 and aborts atomically (never diverges!) ----
        f_nl = tdir / "nl4095.txt"
        f_nl_dst = tdir / "nl4095_dst.txt"
        f_nl.write_bytes(b"\n" * 4095)
        lim_nl = _find_tight_as_limit(
            ["--batch", str(f_nl)],
            b"STATE\nQUIT\n",
            f"NL\nSAVE {f_nl_dst}\nQUIT\n".encode(),
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p = _run_prlimit(lim_nl, ["--batch", str(f_nl)], f"NL\nSAVE {f_nl_dst}\nQUIT\n".encode())
        assert p.returncode == 1 and p.stdout.decode("ascii").splitlines() == ["ERR -12"], (p.returncode, p.stdout)
        assert not f_nl_dst.exists(), "Trailing SAVE ran after line-index OOM!"

        # ---- P1 #3b: CUT/KILL clipboard OOM emits ERR -12 and aborts atomically! ----
        f_cut = tdir / "cut64k.txt"
        f_cut_dst = tdir / "cut64k_dst.txt"
        f_cut.write_bytes(b"z" * 65536)
        lim_cut = _find_tight_as_limit(
            ["--batch", str(f_cut)],
            b"STATE\nQUIT\n",
            f"CUT\nSAVE {f_cut_dst}\nQUIT\n".encode(),
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p = _run_prlimit(lim_cut, ["--batch", str(f_cut)], f"CUT\nSAVE {f_cut_dst}\nQUIT\n".encode())
        assert p.returncode == 1 and p.stdout.decode("ascii").splitlines() == ["ERR -12"], (p.returncode, p.stdout)
        assert not f_cut_dst.exists(), "Trailing SAVE ran after CUT OOM!"
        p_k = _run_prlimit(lim_cut, ["--batch", str(f_cut)], f"KILL\nSAVE {f_cut_dst}\nQUIT\n".encode())
        assert p_k.returncode == 1 and p_k.stdout.decode("ascii").splitlines() == ["ERR -12"], (p_k.returncode, p_k.stdout)
        assert not f_cut_dst.exists(), "Trailing SAVE ran after KILL OOM!"

        # ---- P1 #4: RESET must preserve -R read-only mode! ----
        f_ro = tdir / "ro_reset.txt"
        f_ro.write_bytes(b"original\n")
        p = subprocess.run(
            [str(DEWEDIT), "--batch", "-R", str(f_ro)],
            input=f"RESET\nTYPE hacked\nSAVE {f_ro}\nSTATE\nQUIT\n".encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0, p.stderr
        assert b"ERR -30" in p.stdout, p.stdout
        assert b"STATE len=0 " in p.stdout, p.stdout
        assert f_ro.read_bytes() == b"original\n"

        # ---- P1 #5: Malformed REPL/REPLA/INS/FIND rejected; deliberate empty REPL allowed; >1024B REPL works! ----
        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=b"TYPE abc\nREPL 61 GG\nREPLA 61 6\nDUMPHEX\nREPL 61 \nDUMPHEX\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0, p.stderr
        r_out = p.stdout.decode("ascii").splitlines()
        assert r_out[0] == "ERR -22", r_out
        assert r_out[1] == "ERR -22", r_out
        assert r_out[2] == "HEX " + b"abc".hex(), r_out
        assert r_out[3] == "REPLACED 1", r_out
        assert r_out[4] == "HEX " + b"bc".hex(), r_out

        big_n = (b"N" * 1500).hex()
        big_r = (b"R" * 1600).hex()
        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=f"INS {big_n}\nREPL {big_n} {big_r}\nSTATE\nQUIT\n".encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"REPLACED 1" in p.stdout and b"STATE len=1600 " in p.stdout, p.stdout

        # ---- P1 #6: CRLF line ending handling (END before \r, BS removes \r\n, NL inserts \r\n) ----
        f_crlf = tdir / "crlf.txt"
        f_crlf.write_bytes(b"a\r\nb\r\n")
        p = subprocess.run(
            [str(DEWEDIT), "--batch", str(f_crlf)],
            input=b"END\nTYPE !\nNL\nTYPE c\nDUMPHEX\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0, p.stderr
        assert ("HEX " + b"a!\r\nc\r\nb\r\n".hex()).encode() in p.stdout, p.stdout

        p = subprocess.run(
            [str(DEWEDIT), "--batch", str(f_crlf)],
            input=b"GOTO 2 1\nBS\nDUMPHEX\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and ("HEX " + b"ab\r\n".hex()).encode() in p.stdout, p.stdout

        # ---- P1 #7: Chained symlinks (outer -> inner -> target), symlink loop ELOOP, embedded NUL in SAVE ----
        target_f = tdir / "chain_target.txt"
        inner_l = tdir / "chain_inner.txt"
        outer_l = tdir / "chain_outer.txt"
        target_f.write_bytes(b"v1\n")
        os.symlink("chain_target.txt", inner_l)
        os.symlink("chain_inner.txt", outer_l)
        p = subprocess.run(
            [str(DEWEDIT), "--batch", str(outer_l)],
            input=b"END\nTYPE _v2\nSAVE\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"SAVED 0" in p.stdout, p.stdout
        assert outer_l.is_symlink() and inner_l.is_symlink(), "Chained symlink was replaced with a regular file!"
        assert target_f.read_bytes() == b"v1_v2\n", target_f.read_bytes()

        # Symlink cycle -> ELOOP (-40)
        loop_a = tdir / "loop_a"
        loop_b = tdir / "loop_b"
        os.symlink("loop_b", loop_a)
        os.symlink("loop_a", loop_b)
        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=f"TYPE x\nSAVE {loop_a}\nQUIT\n".encode(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"ERR -40" in p.stdout, p.stdout

        # Embedded NUL in SAVE path -> EINVAL (-22), never creates truncated prefix file!
        trunc_prefix = tdir / "bad_prefix"
        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=b"TYPE secret\nSAVE " + str(trunc_prefix).encode() + b"\x00suffix\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"ERR -22" in p.stdout, p.stdout
        assert not trunc_prefix.exists(), "Embedded NUL created truncated prefix file!"

        # ---- P1 #8: New file respects umask (077 -> 0600); existing 0000 mode is preserved, never widened! ----
        f_umask = tdir / "umask_new.txt"
        old_umask = os.umask(0o077)
        try:
            p = subprocess.run(
                [str(DEWEDIT), "--batch", str(f_umask)],
                input=b"TYPE private\nSAVE\nQUIT\n",
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )
        finally:
            os.umask(old_umask)
        assert p.returncode == 0 and b"SAVED 0" in p.stdout, p.stdout
        assert stat.S_IMODE(f_umask.stat().st_mode) == 0o600, oct(stat.S_IMODE(f_umask.stat().st_mode))

        f_zero = tdir / "mode_zero.txt"
        f_zero.write_bytes(b"old\n")
        os.chmod(f_zero, 0o000)
        try:
            p = subprocess.run(
                [str(DEWEDIT), "--batch"],
                input=f"TYPE new\nSAVE {f_zero}\nQUIT\n".encode(),
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=10,
            )
            assert p.returncode == 0 and b"SAVED 0" in p.stdout, p.stdout
            assert stat.S_IMODE(f_zero.stat().st_mode) == 0o000, oct(stat.S_IMODE(f_zero.stat().st_mode))
        finally:
            os.chmod(f_zero, 0o600)
        assert f_zero.read_bytes() == b"new"

        # ---- P1 #9 & P2 #8: RENDER never mutates document/undo & full_bytes is consistent across calls ----
        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=b"RENDER 6 50 2\nSTATE\nUNDO\nDUMPHEX\nRENDER 6 50 2\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0, p.stderr
        ren_lines = p.stdout.decode("ascii").splitlines()
        assert ren_lines[0].startswith("RENDER_NS "), ren_lines
        assert ren_lines[1] == "STATE len=0 lines=1 cur=0 line=0 col=0 mod=0 undo=0/0", ren_lines
        assert ren_lines[2] == "HEX ", ren_lines
        assert ren_lines[3].startswith("RENDER_NS "), ren_lines
        fb1 = dict(tok.split("=") for tok in ren_lines[0].split()[1:])["full_bytes"]
        fb2 = dict(tok.split("=") for tok in ren_lines[3].split()[1:])["full_bytes"]
        assert int(fb1) > 0 and fb1 == fb2, (ren_lines[0], ren_lines[3])

        # ---- P2 #1 & P3 #3: PTY EOF clean exit (no CPU spin) & exact 19-byte startup escape ----
        m_fd, s_fd = pty.openpty()
        set_pty_size(s_fd, 24, 80)
        eof_proc = subprocess.Popen(
            [str(DEWEDIT)],
            stdin=s_fd,
            stdout=s_fd,
            stderr=s_fd,
            close_fds=True,
            preexec_fn=os.setsid,
        )
        os.close(s_fd)
        startup = bytearray()
        deadline = time.monotonic() + 0.3
        while time.monotonic() < deadline and len(startup) < 32:
            r, _, _ = select.select([m_fd], [], [], 0.05)
            if r:
                startup.extend(os.read(m_fd, 4096))
        assert bytes(startup).startswith(b"\x1b[?1049h\x1b[0m\x1b[2J\x1b[H"), bytes(startup[:32])
        # Close PTY master -> EOF/SIGHUP must exit cleanly within 2s (no 100% CPU spin)!
        os.close(m_fd)
        rc_eof = eof_proc.wait(timeout=2.0)
        assert rc_eof == 0 or rc_eof == -signal.SIGHUP, f"Unexpected PTY EOF rc={rc_eof}"

        # ---- P2 #2: CSI `31~` must NOT delete; invalid UTF-8 `\xc3\x13` must NOT swallow Ctrl-S! ----
        f_key = tdir / "key_edge.txt"
        f_key.write_bytes(b"abc")
        sess = PtySession([str(f_key)], rows=24, cols=80)
        sess.drain(0.15)
        sess.send(b"\x1b[31~", 0.08)   # Unknown CSI 31~ must be ignored, NOT treated as Delete (3~)!
        sess.send(b"Z", 0.08)          # Insert 'Z' -> "Zabc"
        sess.send(b"\xc3\x13", 0.12)   # Invalid UTF-8 lead 0xC3 followed by Ctrl-S (0x13) -> must save!
        sess.send(b"\x11", 0.10)       # Single Ctrl-Q succeeds because file was saved (not dirty)!
        rc, _ = sess.finish()
        assert rc == 0, f"Expected clean save+quit after invalid UTF-8 lead + Ctrl-S, got rc={rc}"
        assert f_key.read_bytes() == b"Zabc", f_key.read_bytes()

        # ---- P2 #3: Unnamed interactive buffer Ctrl-S prompts "Save as: " and saves! ----
        f_unnamed = tdir / "saved_from_unnamed.txt"
        sess = PtySession([], rows=24, cols=80)
        sess.drain(0.15)
        sess.send(b"hello unnamed", 0.08)
        prompt_out = sess.send(b"\x13", 0.10)
        assert b"Save as:" in prompt_out, f"Missing 'Save as:' prompt: {prompt_out!r}"
        sess.send(str(f_unnamed).encode() + b"\r", 0.12)
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0
        assert f_unnamed.read_bytes() == b"hello unnamed", f_unnamed.read_bytes()

        # ---- P2 #4: --tab-width=8 visual col, FIND desired_col sync, UTF-8 GOTO boundary snap ----
        f_tw = tdir / "tw.txt"
        f_tw.write_bytes("\tX\n12345678Y\n".encode("utf-8"))
        p = subprocess.run(
            [str(DEWEDIT), "--batch", "--tab-width=8", str(f_tw)],
            input=b"RIGHT\nDOWN\nSTATE\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"line=1 col=8 " in p.stdout, p.stdout

        p = subprocess.run(
            [str(DEWEDIT), "--batch"],
            input=b"TYPE " + "éx".encode("utf-8") + b"\nGOTO 1 2\nSTATE\nQUIT\n",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p.returncode == 0 and b"cur=0 line=0 col=0 " in p.stdout, p.stdout

        # ---- P2 #5: >65,536-byte line horizontal scroll + multiline state + combining marks in PTY ----
        f_long = tdir / "long_line.c"
        f_long.write_bytes((b"X" * 66000) + b"TAIL_MARKER/*\nint after = 1;\n*/\n" + "e\u0301\n".encode("utf-8"))
        sess = PtySession([str(f_long)], rows=12, cols=80)
        init_out = sess.drain(0.20)
        assert "e\u0301".encode("utf-8") in init_out, "Combining mark U+0301 dropped from rendered output!"
        # Jump to end of 66,013-byte line 1 -> must render TAIL_MARKER (not blank!)
        end_out = sess.send(b"\x1b[F", 0.15)
        assert b"TAIL_MARKER" in end_out, f"Horizontal scroll past 65536B failed to render tail: {end_out[-300:]!r}"
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0

        # ---- P2 #6: --script=. exits non-zero; /dev/full stdout exits non-zero; -c trailing \n works ----
        p_dir_sc = subprocess.run(
            [str(DEWEDIT), "--script", str(tdir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p_dir_sc.returncode != 0, f"--script=<dir> must exit non-zero, got {p_dir_sc.returncode}"

        if os.path.exists("/dev/full"):
            with open("/dev/full", "wb") as df:
                p_full = subprocess.run(
                    [str(DEWEDIT), "-c", "STATE"],
                    stdout=df,
                    stderr=subprocess.PIPE,
                    timeout=10,
                )
            assert p_full.returncode != 0, "Writing batch output to /dev/full must fail non-zero!"

        f_c = tdir / "c_trailing_nl.txt"
        p_c = subprocess.run(
            [str(DEWEDIT), "-c", f"TYPE ok\nSAVE {f_c}\nSTATE\n"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=10,
        )
        assert p_c.returncode == 0 and b"SAVED 0" in p_c.stdout and b"STATE len=2 " in p_c.stdout, p_c.stdout
        assert f_c.read_bytes() == b"ok"

        # ---- P3 #2 & R2-5/R2-7: TMPDIR-independent overlapping search `aa` in `aaa` (BOTH Ctrl-N & Ctrl-P!) ----
        f_ov = tdir / "overlap.txt"
        f_ov.write_bytes(b"aaa")
        sess = PtySession(["overlap.txt"], rows=12, cols=120, cwd=tdir)
        sess.drain(0.15)
        f_out = sess.send(b"\x06aa", 0.10)  # Ctrl-F "aa" -> 1 non-overlapping match at offset 0
        assert b"| Matches: " in f_out and b"1" in f_out.split(b"\x1b[?2026h")[-1], f_out
        sess.send(b"\r", 0.08)             # Enter / Ctrl-N wraps to offset 0 (NOT overlapping offset 1!)
        sess.send(b"\x10", 0.08)           # Ctrl-P also wraps to offset 0 (NOT overlapping offset 1!)
        sess.send(b"\x1b", 0.10)           # Esc out of find mode
        sess.send(b"Z", 0.08)              # Insert 'Z' at cursor -> must be "Zaaa", NOT "aZaa"!
        sess.send(b"\x13", 0.10)
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0
        assert f_ov.read_bytes() == b"Zaaa", f_ov.read_bytes()

        # ---- R2-1 (P1) & R3-5 (P3): TMPDIR-length-safe Save As 1,027B path & >4,095B overflow rejection ----
        def _make_dir_for_target(base: pathlib.Path, target_len: int, comp_char: str) -> tuple[pathlib.Path, int]:
            d = base
            while True:
                rem = target_len - len(str(d)) - 1
                if 16 <= rem <= 120:
                    return d, rem
                assert rem > 120, f"Base dir length {len(str(d))} too close to target {target_len}"
                step = min(60, rem - 40)
                d = d / (comp_char * step)
                d.mkdir(exist_ok=True)

        deep, rem_to_1023 = _make_dir_for_target(tdir, 1023, "d")
        prefix_1023 = deep / ("f" * rem_to_1023)
        full_1027 = deep / (("f" * rem_to_1023) + ".txt")
        assert len(str(prefix_1023)) == 1023 and len(str(full_1027)) == 1027
        prefix_1023.write_bytes(b"MUST_NOT_BE_OVERWRITTEN")

        sess = PtySession([], rows=12, cols=120)
        sess.drain(0.15)
        sess.send(b"saved_1027_payload", 0.08)
        sess.send(b"\x13", 0.08)
        path_bytes = str(full_1027).encode("ascii")
        # Send in chunks so PTY canonical/raw buffers don't drop bytes
        for off in range(0, len(path_bytes), 200):
            sess.send(path_bytes[off : off + 200], 0.03)
        sess.send(b"\r", 0.15)
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0
        assert prefix_1023.read_bytes() == b"MUST_NOT_BE_OVERWRITTEN", "1,027B Save As truncated and overwrote 1,023B file!"
        assert full_1027.read_bytes() == b"saved_1027_payload", full_1027.read_bytes()

        # Oversized (>4095B) Save As path MUST be rejected ("Filename too long"), never saving a truncated prefix!
        deep2, rem_to_4095 = _make_dir_for_target(deep, 4095, "p")
        prefix_4095 = deep2 / ("q" * rem_to_4095)
        over_4100 = str(prefix_4095) + ".long"
        assert len(str(prefix_4095)) == 4095 and len(over_4100) == 4100
        prefix_4095.write_bytes(b"KEEP_4095_INTACT")

        sess = PtySession([], rows=12, cols=120)
        sess.drain(0.15)
        sess.send(b"oversized_payload", 0.08)
        sess.send(b"\x13", 0.08)
        ob = over_4100.encode("ascii")
        for off in range(0, len(ob), 200):
            sess.send(ob[off : off + 200], 0.02)
        rej_out = sess.send(b"\r", 0.15)
        assert b"Filename too long" in rej_out, f"Missing overflow rejection: {rej_out[-200:]!r}"
        sess.send(b"\x11", 0.08)
        sess.send(b"\x11", 0.10)  # Force quit dirty buffer
        rc, _ = sess.finish()
        assert rc == 0
        assert prefix_4095.read_bytes() == b"KEEP_4095_INTACT", "Oversized Save As truncated and overwrote 4,095B file!"

        # ---- R2-2 (P1): Same-read-block batch command-buffer OOM aborts BEFORE executing trailing SAVE! ----
        dst_oom_blk = tdir / "same_block_dst.txt"
        dst_oom_blk.write_bytes(b"SAFE_ORIGINAL")
        blk_script = b"TYPE first\nTYPE " + (b"A" * 66000) + f"\nSAVE {dst_oom_blk}\nQUIT\n".encode()
        lim_blk = _find_tight_as_limit(
            ["--batch"],
            b"TYPE first\nQUIT\n",
            blk_script,
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p_blk = _run_prlimit(lim_blk, ["--batch"], blk_script)
        assert p_blk.returncode == 1 and b"ERR -12" in p_blk.stdout, (p_blk.returncode, p_blk.stdout)
        assert b"SAVED 0" not in p_blk.stdout, p_blk.stdout
        assert dst_oom_blk.read_bytes() == b"SAFE_ORIGINAL", "SAVE executed after command-buffer OOM in same read block!"

        # ---- R2-3 (P2): Individual batch edit OOM (`TYPE A` then `SAVE dst`) aborts with rc=1, never saves unedited! ----
        f_e64 = tdir / "edit64k.txt"
        f_e64_dst = tdir / "edit64k_dst.txt"
        f_e64.write_bytes(b"E" * 65536)
        edit_script = f"TYPE A\nSAVE {f_e64_dst}\nQUIT\n".encode()
        lim_edit = _find_tight_as_limit(
            ["--batch", str(f_e64)],
            b"STATE\nQUIT\n",
            edit_script,
            lambda p: p.returncode == 1 and b"ERR -12" in p.stdout,
        )
        p_ed = _run_prlimit(lim_edit, ["--batch", str(f_e64)], edit_script)
        assert p_ed.returncode == 1 and b"ERR -12" in p_ed.stdout and b"SAVED 0" not in p_ed.stdout, (
            p_ed.returncode, p_ed.stdout
        )
        assert not f_e64_dst.exists(), "Unedited buffer was saved after TYPE A OOM!"

        # ---- R2-4 (P2): Failed CUT under OOM preserves BOTH document AND previous clipboard! ----
        f_clip = tdir / "clip_oom.txt"
        orig_clip_data = b"keep\n" + (b"B" * 65536) + b"\n"
        f_clip.write_bytes(orig_clip_data)
        # Find tight AS ceiling where PTY starts, cuts short line 1 ("keep\n"), fails OOM on huge line 2 ("B"*65536+"\n"),
        # and still has room for Ctrl-U (pastes "keep\n" back into existing gap) + Ctrl-S!
        clip_tested = False
        for limit_kib in range(1152, 3072, 64):
            f_clip.write_bytes(orig_clip_data)
            sess = PtySession(
                ["--no-color", str(f_clip)],
                rows=12,
                cols=80,
                cmd_prefix=["prlimit", f"--as={limit_kib * 1024}", "--"],
            )
            init_b = sess.drain(0.18)
            if sess.proc.poll() is not None or b"keep" not in init_b:
                try:
                    sess.proc.kill()
                    sess.proc.wait(timeout=1.0)
                except Exception:
                    pass
                os.close(sess.master_fd)
                os.close(sess.slave_fd)
                continue
            # Cut line 1 ("keep\n"), then attempt to cut huge line 2 ("B"*65536+"\n")
            sess.send(b"\x0b", 0.10)   # Ctrl-K line 1 -> succeeds (clipboard = "keep\n")
            sess.send(b"\x0b", 0.12)   # Ctrl-K line 2 -> fails OOM at tight ceiling (must preserve clipboard!)
            sess.send(b"\x15", 0.10)   # Ctrl-U paste -> MUST paste "keep\n", NOT "B"*65536+"\n"!
            sess.send(b"\x13", 0.12)   # Ctrl-S save
            sess.send(b"\x11", 0.08)   # Ctrl-Q
            if sess.proc.poll() is None:
                sess.send(b"\x11", 0.08)
            rc, _ = sess.finish()
            saved = f_clip.read_bytes()
            if saved == orig_clip_data:
                # Line 1 was cut & pasted back while line 2 remained uncut (OOM preserved both doc and clipboard!)
                clip_tested = True
                break
            elif saved == b"keep\n":
                # Not tight enough — line 2 cut succeeded (which shouldn't happen at tighter limits)
                break
            else:
                raise AssertionError(f"Failed CUT corrupted clipboard/doc (len={len(saved)} vs {len(orig_clip_data)})!")
        assert clip_tested, "Could not exercise failed-CUT clipboard preservation under prlimit --as"

        # ---- R2-6 (P3): Multiple combining marks per cell (`a\u0323\u0302`) render & diff intact! ----
        f_comb = tdir / "multi_comb.txt"
        cluster = "a\u0323\u0302"
        f_comb.write_bytes((cluster + "\n").encode("utf-8"))
        sess = PtySession([str(f_comb)], rows=12, cols=80)
        comb_out = sess.drain(0.20)
        assert cluster.encode("utf-8") in comb_out, f"Multi-combining cluster a\\u0323\\u0302 dropped: {comb_out!r}"
        # Also verify live diffed typing of stacked combining marks: "b" -> "b\u0323" -> "b\u0323\u0302"
        sess.send(b"\x1b[B", 0.06)  # Down to line 2
        sess.send("b\u0323".encode("utf-8"), 0.08)
        diff_comb = sess.send("\u0302".encode("utf-8"), 0.10)
        assert "b\u0323\u0302".encode("utf-8") in diff_comb, f"Diffed multi-combining update dropped: {diff_comb!r}"
        sess.send(b"\x11", 0.08)
        sess.send(b"\x11", 0.08)
        rc, _ = sess.finish()
        assert rc == 0

        # ---- R3-1 (P2): Prompt overflow rejection & exact backspace recovery in Replace-With! ----
        f_r3_ov = tdir / "repl_ov.txt"
        f_r3_ov.write_bytes(b"qqq")
        sess = PtySession(["repl_ov.txt"], rows=12, cols=80, cwd=tdir)
        sess.drain(0.15)
        # First verify overflowed replacement WITHOUT backspacing is rejected (leaves "qqq" intact!)
        sess.send(b"\x12q\r", 0.08)  # Ctrl-R "q" Enter -> Replace-with prompt
        xs = b"x" * 4096
        for off in range(0, len(xs), 200):
            sess.send(xs[off : off + 200], 0.015)
        rej_r = sess.send(b"\x01", 0.12)  # Ctrl-A must reject overflow, NOT replace!
        assert b"Replacement too long" in rej_r, f"Missing replace overflow rejection: {rej_r[-200:]!r}"
        # Now verify exact Round-3 reproducer: Ctrl-R q Enter, 4096 x's, 4096 Backspaces, Y, Ctrl-A, Ctrl-S -> "YYY"!
        sess.send(b"\x12q\r", 0.08)
        for off in range(0, len(xs), 200):
            sess.send(xs[off : off + 200], 0.015)
        bs = b"\x7f" * 4096
        for off in range(0, len(bs), 200):
            sess.send(bs[off : off + 200], 0.015)
        sess.send(b"Y\x01", 0.12)  # Type 'Y' then Ctrl-A replace all -> "YYY"
        sess.send(b"\x13", 0.10)   # Ctrl-S save
        sess.send(b"\x11", 0.10)   # Ctrl-Q quit
        rc, _ = sess.finish()
        assert rc == 0
        assert f_r3_ov.read_bytes() == b"YYY", f"Expected YYY after overflow+backspace recovery, got {f_r3_ov.read_bytes()!r}"

        # ---- R3-2 (P3): Zero combining-mark diff hash collisions (`a\u0362\u0346` -> `a\u0360\u0300\u0300`)! ----
        f_col = tdir / "comb_collide.txt"
        c_line1 = "a\u0362\u0346"
        c_line2 = "a\u0360\u0300\u0300"
        f_col.write_bytes((c_line1 + "\n" + c_line2 + "\n").encode("utf-8"))
        # 3-row PTY = 1 text row + status + msg -> Down arrow scrolls line 2 into exact same cell (row 0, col gw)!
        sess = PtySession(["comb_collide.txt"], rows=3, cols=40, cwd=tdir)
        out1 = sess.drain(0.15)
        assert c_line1.encode("utf-8") in out1, out1
        out2 = sess.send(b"\x1b[B", 0.12)  # Down arrow -> scrolls to line 2
        assert c_line2.encode("utf-8") in out2, f"Combining-mark diff collision skipped redraw: {out2!r}"
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0

        # ---- R3-3 (P3): Dynamic combining-mark pool handles 18x60 = 1,080 stacked clusters on one screen! ----
        f_1080 = tdir / "comb_1080.txt"
        one_cluster = "a\u0323\u0302"
        f_1080.write_bytes(((one_cluster * 60) + "\n").encode("utf-8") * 18)
        sess = PtySession(["--no-line-numbers", "comb_1080.txt"], rows=20, cols=64, cwd=tdir)
        full_1080 = sess.drain(0.35)
        got_cnt = full_1080.count(one_cluster.encode("utf-8"))
        assert got_cnt == 1080, f"Expected all 1,080 stacked clusters rendered, got {got_cnt}"
        sess.send(b"\x11", 0.10)
        rc, _ = sess.finish()
        assert rc == 0

        # ---- R3-4 (P3): Immediate abort on batch command-buffer OOM on an OPEN pipe (no '\n', no EOF)! ----
        open_pipe_proc = subprocess.Popen(
            ["prlimit", f"--as={lim_blk}", "--", str(DEWEDIT), "--batch"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert open_pipe_proc.stdin is not None and open_pipe_proc.stdout is not None
        try:
            # Write >64 KiB single line WITHOUT '\n' and keep stdin pipe OPEN!
            open_pipe_proc.stdin.write(b"TYPE " + (b"A" * 66000))
            open_pipe_proc.stdin.flush()
            # Must abort with ERR -12 and exit 1 immediately without waiting for '\n' or EOF!
            rc_pipe = open_pipe_proc.wait(timeout=2.0)
            pipe_out = open_pipe_proc.stdout.read()
            assert rc_pipe == 1 and b"ERR -12" in pipe_out, (rc_pipe, pipe_out)
        finally:
            try:
                open_pipe_proc.stdin.close()
            except OSError:
                pass
            if open_pipe_proc.poll() is None:
                open_pipe_proc.kill()
                open_pipe_proc.wait(timeout=1.0)


def main() -> None:
    if not DEWEDIT.exists():
        print(f"Missing binary: {DEWEDIT}", file=sys.stderr)
        sys.exit(1)

    t0 = time.perf_counter()
    print(f"Testing binary: {DEWEDIT}")
    print("[1/7] Running 5,200 randomized edit-script fuzzing iterations vs Python oracle...")
    n_fuzz = run_randomized_fuzzing(sessions=104, ops_per_session=50)
    print(f"      PASS ({n_fuzz:,} randomized fuzz iterations, 100% byte-for-byte + state + search match)")

    print("[2/7] Running dynamic mmap growth stress test (>320 KiB, >6,400 lines, >1,600 undo ops)...")
    test_dynamic_growth_no_caps()
    print("      PASS")

    print("[3/7] Running real Linux PTY interactive edit/UTF-8/undo/redo/cut/paste/save test...")
    test_pty_interactive_editing_and_save()
    print("      PASS")

    print("[4/7] Running real Linux PTY Ctrl-F/Ctrl-R/Ctrl-G/Ctrl-L + live SIGWINCH resize test...")
    test_pty_find_replace_goto_sigwinch()
    print("      PASS")

    print("[5/7] Running real Linux PTY unsaved-changes guard + SIGTERM termios restoration test...")
    test_pty_unsaved_guard_and_sigterm_restore()
    print("      PASS")

    print("[6/7] Running permissions, symlinks, read-only, save-failure, CLI edge cases, & static ELF tests...")
    test_permissions_symlinks_readonly_and_save_errors()
    test_cli_edge_cases_and_static_elf()
    print("      PASS")

    print("[7/7] Running Round-1 & Round-2 P1/P2/P3 regression suite (OOM, Save-As 4K, clipboard, Ctrl-P, multi-comb)...")
    test_round1_p1_p2_p3_regressions()
    print("      PASS")

    dt = time.perf_counter() - t0
    print(f"\nALL DEWEDIT TESTS PASSED ({n_fuzz:,} fuzz iterations + all PTY/CLI/safety/regression tests in {dt:.2f}s)")


if __name__ == "__main__":
    main()
