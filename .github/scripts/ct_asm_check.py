#!/usr/bin/env python3
"""Checks the release assembly of the constant-time code for conditional branches.

The constant time of the field arithmetic, the Poseidon permutation, the map and the
ladder rests on masks that `core::hint::black_box` keeps LLVM from turning back into
branches, which Rust documents as best effort. This reads the assembly of the probes in
rust/ct-tests/src/lib.rs (ct-asm-check.sh builds it, for x86_64 or aarch64), walks from
every probe through everything it calls, directly or not (calls, tail calls and conditional
tail calls), and holds each function to a budget of conditional branches, forward and
backward (BUDGET below). A budget is an upper bound, set to the branches reviewed on the
pinned toolchain: loop counters, and a few on public values. Every other function may not
branch at all. It fails if:

* a function has more conditional branches, of either direction, than its budget;
* the ladder's instances (`ct::ladder::ladder`) reached are not exactly one of 384 bits and
  one of 252 bits (by the const generic in their names), or one lacks its loop branch, or a
  multiplication's probe (LADDER_PROBES) doesn't itself reach its instance: the blinded
  multiplication's, the key's and prove's the 384-bit one, the public one's the 252-bit one;
* a probe in REQUIRED is missing (renamed, inlined), so that nothing would be checked;
* a checked function makes an indirect call or jump (on x86 also with a `notrack` or `bnd`
  prefix; on aarch64 also the pointer-authenticated blraa, blraaz, blrab, blrabz, braa,
  braaz, brab and brabz, and `ret` through a register other than x30), or calls a function
  whose assembly is not in the file;
* a checked function divides integers (x86's div and idiv, aarch64's udiv and sdiv), whose
  time depends on the operands (and which Arm's DIT doesn't cover);
* the control `probe_branch_control`, which branches on its argument, shows no conditional
  branch: then the check is not reading what it means to;
* on aarch64, a DIT wrapper (DIT_PROBES) doesn't call its guarded function between the switch
  on (`set_dit`) and the switch off (`clear_dit`) on one straight line, branches out of itself
  conditionally or indirectly, calls anything but its guarded function, the switches and the
  feature detection, or the guarded work reaches either switch; or a switch doesn't write
  PSTATE.DIT (`msr DIT, #1`, `msr DIT, #0`) once, with no branch, call or return before the
  write and one straight line from it to its return (check_dit);
* an instance of a DIT wrapper's guarded work (DIT_PROBES) is not reached from the checked
  probes: the wrappers aren't walked, so its budget would go unchecked.

Conditional branches are x86's jcc (with jrcxz) and loop, loope and loopne, and aarch64's
b.cond, bc.cond, cbz, cbnz, tbz and tbnz. Same-line comments (`#` on x86, `//` on aarch64,
where `#` starts an immediate) are dropped before any line is matched.

Calls through a register that was loaded from the GOT (`movq memcpy@GOTPCREL(%rip), %r14`,
then `callq *%r14`) count as calls to that symbol, if nothing in between can have changed the
register. Between the load and the call there may only be two-operand `mov` and `lea`
instructions that don't name the register or a part of it, and direct calls, if the register
is callee-saved. Any other instruction (one that may write registers it doesn't name, such as
`cmpxchg` or a one-operand `mul`) or a label (another path could reach the call) forgets the
load, and the call then fails as indirect. EXTERNAL lists the only functions outside the file that a checked function may
call.

A budget is an upper bound, not a proof: a data-dependent branch that replaced a loop's
branch would pass, and so does a function with fewer branches than its budget (only the
ladders must keep their loop branch, and the control its branch). A toolchain update that
adds branches fails the check until the new assembly is reviewed and BUDGET updated. A budget
goes to one function, by its whole path read from the v0 mangled name (V0, `item`), crate
first (`ct_tests::ct::poseidon::permute`): not to a function of another module or crate whose
path ends the same, nor to one whose name merely contains a budgeted one's, nor to a closure or
an item defined inside a budgeted function; a name that doesn't parse gets no budget. The DIT
check tells its functions apart the same way.

With --dudect, it reads the dudect binary's assembly instead (rust/ct-tests/src/bin/dudect.rs)
and checks that each timed window, from a timer read to the next, is one straight line with
one call, of the harness's `timed` (see check_dudect).

Usage: ct_asm_check.py {x86_64|aarch64} FILE.s
       ct_asm_check.py --dudect {x86_64|aarch64} FILE.s
       ct_asm_check.py --build-dir < (cargo metadata --format-version 1 output)
       ct_asm_check.py --self-test
"""

import json
import re
import sys

ARCH = {
    "x86_64": {
        # jcc (jrcxz too), but not jmp; and loop, loope, loopne. Branches, calls and jumps may
        # carry a `bnd` (MPX) or `notrack` (CET) prefix.
        "cond": re.compile(r"^\s+(?:bnd\s+)?(j(?!mp)[a-z]+|loop[a-z]*)\s+(\S+)\s*$"),
        # a direct call, or a jump: a tail call unless its target is a label of the function
        "call": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?(callq?|jmpq?)\s+([^\s*%][^\s,]*)\s*$"),
        # a call through the GOT names its target
        "got": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?(callq?|jmpq?)\s+\*([^\s@]+)@GOTPCREL"),
        # a GOT address loaded into a register, for a call through the register
        "got_load": re.compile(r"^\s+movq\s+([^\s@]+)@GOTPCREL\(%rip\),\s*(%\w+)\s*$"),
        "reg_call": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?(callq?|jmpq?)\s+\*(%\w+)\s*$"),
        "indirect": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?(callq?|jmpq?)\s+\*"),
        # integer division, whose latency depends on its operands: div and idiv, any width
        "div": re.compile(r"^\s+i?div[bwlq]?\s"),
        # AT&T syntax: `#` starts a comment
        "comment": "#",
    },
    "aarch64": {
        # b.cond, and bc.cond (FEAT_HBC)
        "cond": re.compile(r"^\s+(bc?\.[a-z]{2}|cbn?z|tbn?z)\s+(.*)$"),
        "call": re.compile(r"^\s+(bl|b)\s+([^\s][^\s,]*)\s*$"),
        "got": None,
        "got_load": None,
        "reg_call": None,
        # blr and br, and their pointer-authenticated forms (blraa, blraaz, blrab, blrabz, braa,
        # braaz, brab, brabz); and a return through a register other than x30
        "indirect": re.compile(r"^\s+(?:(?:blr|br)(?:a[ab]z?)?\s+|ret\s+(?!x30\s*$)\S)"),
        # integer division, whose latency depends on its operands (FEAT_DIT doesn't cover it)
        "div": re.compile(r"^\s+[us]div\s"),
        # `//` starts a comment; `#` starts an immediate
        "comment": "//",
    },
}

LABEL = re.compile(r"^([^\s:]+):")
# Every A64 branch, call and return mnemonic: direct, indirect and pointer-authenticated.
A64_BRANCH = re.compile(
    r"^\s+(b|bl|br|blr|bra[ab]z?|blra[ab]z?|ret|reta[ab]|eret|ereta[ab]|cbn?z|tbn?z|bc?\.[a-z]{2})\b"
)

# x86_64 registers, each with the names of its parts; and the ones a call may change (System V).
X86_PARTS = {
    "%rax": ("%rax", "%eax", "%ax", "%al", "%ah"),
    "%rbx": ("%rbx", "%ebx", "%bx", "%bl", "%bh"),
    "%rcx": ("%rcx", "%ecx", "%cx", "%cl", "%ch"),
    "%rdx": ("%rdx", "%edx", "%dx", "%dl", "%dh"),
    "%rsi": ("%rsi", "%esi", "%si", "%sil"),
    "%rdi": ("%rdi", "%edi", "%di", "%dil"),
    "%rbp": ("%rbp", "%ebp", "%bp", "%bpl"),
    **{f"%r{i}": (f"%r{i}", f"%r{i}d", f"%r{i}w", f"%r{i}b") for i in range(8, 16)},
}
X86_CALLER_SAVED = {"%rax", "%rcx", "%rdx", "%rsi", "%rdi", "%r8", "%r9", "%r10", "%r11"}
VERBOSE = False

# The probes that must be there, all checked, with everything they call.
REQUIRED = [
    "probe_ct_mul",
    "probe_mul_public",
    "probe_proj_add",
    "probe_fp_mul",
    "probe_fp_add",
    "probe_fp_sub",
    "probe_fp_neg",
    "probe_fp_select",
    "probe_fp_cswap",
    "probe_fp_masks",
    "probe_fp_bytes",
    "probe_fs_mul",
    "probe_fs_add",
    "probe_fs_from_fp",
    "probe_fs_key_bytes",
    "probe_permute",
    "probe_sqrt_ratio",
    "probe_invert",
    "probe_map_to_curve",
    "probe_key_from_bytes",
    "probe_key_from_rng",
    "probe_prove",
]
CONTROL = "probe_branch_control"


def ct(*segments):
    """The whole path of an item of the constant-time code, which ct-tests compiles as its
    module `ct` (rust/ct-tests/src/lib.rs): `ct_tests::ct::...`, crate first."""
    return ("ct_tests", "ct", *segments)


# The DIT guards' wrappers, by probe: the guarded function each must call between the switch on
# and the switch off, on aarch64 (see check_dit).
DIT_PROBES = {
    "probe_dit_prove": ct("vrf", "prove_guarded"),
    "probe_dit_key_from_bytes": ct("secret", "key_from_bytes_be_guarded"),
    "probe_dit_key_from_rng": ct("secret", "key_from_rng_guarded"),
}
SET_DIT = ct("dit", "aarch64", "set_dit")
CLEAR_DIT = ct("dit", "aarch64", "clear_dit")
# What else a DIT wrapper may call (`bl`), outside its guarded sequence: the guard's read of
# PSTATE.DIT, and std's run-time detection of FEAT_DIT, whose results choose the path.
DIT_HELPERS = [
    ct("dit", "aarch64", "read_dit"),
    ("std_detect", "detect", "cache", "detect_and_initialize"),
]
# A return through x30, plain or authenticated.
A64_RET = re.compile(r"^\s+(ret(\s+x30)?|reta[ab])\s*$")
# Not held to branch budgets: the DIT probes branch on CPU feature detection.
UNCHECKED = {CONTROL, "probe_dit"} | set(DIT_PROBES)
# Functions outside the file that a checked function may call: the C library's memcpy, for the
# compiler's copies of results and buffers, of public lengths (fixed by a type, or the length of
# the key bytes' words). Its branches depend on the length and the addresses, never on the bytes
# copied.
EXTERNAL = {"memcpy"}
# The ladder, `ct_tests::ct::ladder::ladder` (by its path, see `item`), and its instances by
# their const generic (the scalar's bits, `Kj<hex>_` in the mangled name): the blinded
# multiplication's 384 bits and the public one's 252 bits, one each.
LADDER = ct("ladder", "ladder")
LADDER_BITS = re.compile(r"6ladder6ladderKj([0-9a-f]+)_")
LADDER_SIZES = [252, 384]
# The probes of multiplications, by the ladder instance each must reach itself: the blinded
# multiplication (by a secret: the key's and prove's too) the 384-bit one, the public
# multiplication the 252-bit one. Counting the instances over all the probes together would
# pass if, say, the public probe alone reached both.
LADDER_PROBES = {
    "probe_ct_mul": 384,
    "probe_key_from_bytes": 384,
    "probe_key_from_rng": 384,
    "probe_prove": 384,
    "probe_mul_public": 252,
}

# (path, (forward, backward), why): the most conditional branches a function may have, by its
# whole path (see `item`: the crate, the modules, or the impl's type, then the function's name,
# each whole, all of them), or by its exact name for the probes, which aren't mangled. The first
# match decides; any other function, one of another module or crate whose path ends the same, a
# closure of a budgeted function or an item defined inside one included: none.
BUDGET = [
    (LADDER, (0, 1), "the loop counter"),
    (ct("field", "Mont", "pow_public"), (1, 1), "a bit of the public exponent; the loop counter"),
    (ct("field", "Mont", "pow2k"), (1, 1), "the public count of 0; the loop counter"),
    (ct("field", "Mont", "sqrt_ratio"), (0, 1), "the counter of the 192 rounds"),
    (ct("poseidon", "permute"), (0, 5), "the counters of the rounds' loops"),
    ("probe_permute", (0, 5), "the counters of the rounds' loops"),
    ("probe_ct_mul", (1, 0), "whether the product is the identity, only for k = 0"),
    (
        ct("poseidon", "Hasher", "update"),
        (1, 0),
        "the parity of the number of inputs absorbed, public",
    ),
    (
        ct("vrf", "hash_to_field"),
        (1, 1),
        "alpha's length, public: an empty alpha; the loop over it",
    ),
    (
        ct("vrf", "prove_guarded"),
        (1, 0),
        "prove's public outcome, at its end: a nonce out of range or a failed self-check",
    ),
    (
        ct("secret", "key_from_bytes_be_guarded"),
        (1, 1),
        "the key's validity (an invalid key is refused) and the identity from the ladder (only "
        "for x = 0, refused before): public outcomes; one is laid out backward",
    ),
    (
        ct("secret", "key_from_rng_guarded"),
        (2, 1),
        "x = 0 (refused) and the identity from the ladder (only for x = 0): public outcomes; "
        "the loop over the 64 bytes' 32-byte words",
    ),
]

# Rust's v0 symbol names (RFC 2603, `-C symbol-mangling-version=v0`), parsed far enough to name
# the item a symbol is: a budget then goes to one function by its whole path, crate first, never
# to one of another module whose path ends the same (`ct_tests::other::poseidon::permute`), nor
# to another whose mangled name merely contains the same text (`17permute_optimized` holds
# `7permute`), nor to a closure or an item nested in a budgeted function, whose names hold their
# parent's.
B62 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
BASIC_TYPES = set("abcdefhijlmnopstuvxyz")


class V0:
    """A parser of one v0 symbol name. `path()` gives the segments of the item's path, crate
    first, as (kind, name): ("crate", name), ("impl", the impl's type's name), or (namespace,
    name) for a nested path: `v` a value (a function), `t` a type or module, `C` a closure,
    `S` a shim. Generic arguments, types and the instantiating crate are read and dropped.
    Anything it doesn't know raises ValueError or IndexError."""

    def __init__(self, s):
        self.s = s

    def num62(self, i):
        j = i
        while self.s[j] != "_":
            if self.s[j] not in B62:
                raise ValueError(self.s)
            j += 1
        v = 0
        for ch in self.s[i:j]:
            v = v * 62 + B62.index(ch)
        return (v + 1 if j > i else 0), j + 1

    def backref(self, i):
        v, j = self.num62(i + 1)
        pos = 2 + v  # counted from after `_R`
        if pos >= i:
            raise ValueError(self.s)
        return pos, j

    def undisambiguated(self, i):
        if self.s[i] == "u":
            i += 1
        j = i
        while self.s[j].isdigit():
            j += 1
        if j == i:
            raise ValueError(self.s)
        n = int(self.s[i:j])
        if n and self.s[j] == "_":
            j += 1
        if j + n > len(self.s):
            raise ValueError(self.s)
        return self.s[j : j + n], j + n

    def ident(self, i):
        if self.s[i] == "s":
            _, i = self.num62(i + 1)
        return self.undisambiguated(i)

    def path(self, i):
        c = self.s[i]
        if c == "C":
            name, i = self.ident(i + 1)
            return [("crate", name)], i
        if c == "N":
            ns = self.s[i + 1]
            if not ns.isalpha():
                raise ValueError(self.s)
            inner, i = self.path(i + 2)
            name, i = self.ident(i)
            return inner + [(ns, name)], i
        if c in "MX":
            if self.s[i + 1] == "s":
                _, i = self.num62(i + 2)
            else:
                i += 1
            segs, i = self.path(i)
            name, i = self.type(i)
            if c == "X":
                _, i = self.path(i)
            return segs + [("impl", name)], i
        if c == "Y":
            name, i = self.type(i + 1)
            _, i = self.path(i)
            return [("impl", name)], i
        if c == "I":
            segs, i = self.path(i + 1)
            while self.s[i] != "E":
                i = self.generic_arg(i)
            return segs, i + 1
        if c == "B":
            pos, i = self.backref(i)
            return self.path(pos)[0], i
        raise ValueError(self.s)

    def type(self, i):
        c = self.s[i]
        if c in BASIC_TYPES:
            return c, i + 1
        if c in "CNMXYI":
            segs, i = self.path(i)
            return segs[-1][1], i
        if c == "B":
            pos, i = self.backref(i)
            return self.type(pos)[0], i
        if c == "A":
            _, i = self.type(i + 1)
            return "[_; N]", self.const(i)
        if c == "S":
            return "[_]", self.type(i + 1)[1]
        if c in "RQ":
            i += 1
            if self.s[i] == "L":
                _, i = self.num62(i + 1)
            return "&", self.type(i)[1]
        if c in "PO":
            return "*", self.type(i + 1)[1]
        if c == "F":
            i += 1
            if self.s[i] == "G":
                _, i = self.num62(i + 1)
            if self.s[i] == "U":
                i += 1
            if self.s[i] == "K":
                i = i + 2 if self.s[i + 1] == "C" else self.undisambiguated(i + 1)[1]
            while self.s[i] != "E":
                _, i = self.type(i)
            return "fn", self.type(i + 1)[1]
        if c == "D":
            i += 1
            if self.s[i] == "G":
                _, i = self.num62(i + 1)
            while self.s[i] != "E":
                _, i = self.path(i)
                while self.s[i] == "p":
                    _, i = self.undisambiguated(i + 1)
                    _, i = self.type(i)
            if self.s[i + 1] != "L":
                raise ValueError(self.s)
            return "dyn", self.num62(i + 2)[1]
        if c == "T":
            i += 1
            while self.s[i] != "E":
                _, i = self.type(i)
            return "()", i + 1
        raise ValueError(self.s)

    def const(self, i):
        c = self.s[i]
        if c == "p":
            return i + 1
        if c == "B":
            return self.backref(i)[1]
        if c not in BASIC_TYPES:
            raise ValueError(self.s)
        i += 1
        if self.s[i] == "n":
            i += 1
        j = self.s.index("_", i)
        if any(ch not in "0123456789abcdef" for ch in self.s[i:j]):
            raise ValueError(self.s)
        return j + 1

    def generic_arg(self, i):
        if self.s[i] == "L":
            return self.num62(i + 1)[1]
        if self.s[i] == "K":
            return self.const(i + 1)
        return self.type(i)[1]

    def symbol(self):
        """The item's path, or ValueError: the whole name must parse (but a vendor suffix
        after `.` or `$`, such as LLVM's `.llvm.N`)."""
        if not self.s.startswith("_R"):
            raise ValueError(self.s)
        i = 2
        while self.s[i].isdigit():  # the encoding version
            i += 1
        segs, i = self.path(i)
        if i < len(self.s) and self.s[i] not in ".$":
            _, i = self.path(i)  # the instantiating crate
        if i < len(self.s) and self.s[i] not in ".$":
            raise ValueError(self.s)
        return segs


def item(name):
    """The path of the function that the symbol `name` is, as the names of its segments (crate
    first), or None: not a v0 name, not a function (`v`), or a closure, shim or other item
    defined inside a function, which is not the function itself."""
    try:
        segs = V0(name).symbol()
    except (ValueError, IndexError):
        return None
    if segs[-1][0] != "v" or any(k == "v" or k.isupper() for k, _ in segs[:-1]):
        return None
    return tuple(n for _, n in segs)


def is_fn(name, path):
    """Whether `name` is the function whose whole path, crate first, is `path`: not one of
    another module or crate whose path ends the same."""
    return item(name) == tuple(path)


def budget(name):
    for key, allowed, why in BUDGET:
        if (name == key) if isinstance(key, str) else is_fn(name, key):
            return allowed, why
    return (0, 0), "none"


def functions(lines, arch):
    """Function name -> its lines, from its label to `.Lfunc_end`, without same-line comments
    (which would hide an instruction from the patterns, all anchored at the line's end)."""
    out, name, body = {}, None, []
    declared = set()
    for line in lines:
        line = line.split(ARCH[arch]["comment"])[0].rstrip()
        m = re.match(r"^\s+\.type\s+([^,]+),\s*[@%]function", line)
        if m:
            declared.add(m.group(1))
            continue
        m = LABEL.match(line)
        if m and m.group(1) in declared and name is None:
            name, body = m.group(1), []
            continue
        if name is not None:
            if line.startswith(".Lfunc_end"):
                out[name] = body
                name = None
            else:
                body.append(line)
    return out


class Checker:
    def __init__(self, arch, funcs):
        self.p = ARCH[arch]
        self.funcs = funcs
        self.errors = []

    def branches(self, body):
        """The conditional branches: (index, mnemonic, target, backward)."""
        labels = {LABEL.match(l).group(1): i for i, l in enumerate(body) if LABEL.match(l)}
        out = []
        for i, line in enumerate(body):
            m = self.p["cond"].match(line)
            if m:
                target = m.group(2).split(",")[-1].strip()
                out.append((i, m.group(1), target, target in labels and labels[target] < i))
        return out

    def callees(self, f, body):
        """Every target outside the function's own labels: calls, tail calls, and conditional
        branches out of it (conditional tail calls), whatever their names look like."""
        labels = {LABEL.match(l).group(1) for l in body if LABEL.match(l)}
        out = set()
        # register -> the GOT symbol loaded into it, while nothing can have changed it since
        loaded = {}
        for line in body:
            if LABEL.match(line):
                loaded.clear()
                continue
            if self.p["got"]:
                m = self.p["got_load"].match(line)
                if m and m.group(2) in X86_PARTS:
                    loaded[m.group(2)] = m.group(1)
                    continue
                m = self.p["reg_call"].match(line)
                if m and m.group(2) in loaded:
                    out.add(loaded[m.group(2)])
                    for r in X86_CALLER_SAVED:
                        loaded.pop(r, None)
                    continue
                ins = line.split("#")[0].strip()
                if loaded and ins and not ins.startswith("."):
                    op = ins.split()[0]
                    explicit = re.match(r"(mov|lea)[a-z]*$", op) and "," in ins
                    if not explicit and not self.p["call"].match(line):
                        loaded.clear()
                words = set(re.findall(r"%\w+", line))
                for r in list(loaded):
                    if words & set(X86_PARTS[r]):
                        del loaded[r]
            m = self.p["cond"].match(line) or self.p["call"].match(line)
            if m:
                target = m.group(2).split(",")[-1].strip()
                if target not in labels:
                    out.add(target.split("@")[0])
                if self.p["got"] and m.group(1).startswith("call"):
                    for r in X86_CALLER_SAVED:
                        loaded.pop(r, None)
                continue
            if self.p["got"]:
                m = self.p["got"].match(line)
                if m:
                    out.add(m.group(2))
                    for r in X86_CALLER_SAVED:
                        loaded.pop(r, None)
                    continue
            if self.p["indirect"].match(line):
                self.errors.append(f"{f}: indirect call or jump: {line.strip()}")
        return out

    def reached(self, roots):
        """The functions `roots` reach, without checking them (the checked walk records any
        error on the way)."""
        n = len(self.errors)
        seen = self.walk(roots, lambda f, b: None)
        del self.errors[n:]
        return seen

    def walk(self, roots, rule):
        """Checks `roots` and everything they call with `rule(name, branches)`, which returns
        an error or None. Returns the functions seen."""
        seen, todo = set(), list(roots)
        while todo:
            f = todo.pop()
            if f in seen:
                continue
            seen.add(f)
            if f not in self.funcs:
                if f in EXTERNAL:
                    continue
                self.errors.append(f"a checked function calls {f}, whose assembly is not in the file")
                continue
            body = self.funcs[f]
            err = rule(f, self.branches(body))
            if err:
                self.errors.append(f"{f}: {err}")
            for line in body:
                if self.p["div"].match(line):
                    self.errors.append(f"{f}: integer division, of variable time: {line.strip()}")
            todo.extend(self.callees(f, body))
        return seen


def within_budget(f, b):
    (fwd, back), why = budget(f)
    forward = [x for x in b if not x[3]]
    backward = [x for x in b if x[3]]
    if len(forward) > fwd or len(backward) > back:
        return (
            f"{len(forward)} forward and {len(backward)} backward conditional branches, "
            f"budget {fwd} and {back} ({why}): {b}"
        )
    return None


def check_dit(c, funcs):
    """On aarch64, each DIT wrapper calls its guarded function between the switch on and the
    switch off:

    * among its calls and tail calls, in order, `bl set_dit`, then `bl GUARDED` (a call that
      returns), then a call or tail call to `clear_dit`, on one straight line: no label
      (another path could join it), branch, call or return between `set_dit` and `clear_dit`
      but the one call of the work, so that every path through the switch on runs the work
      and then the switch off;
    * a call of `clear_dit` that returns (`bl`) is followed by one straight line to a return;
    * any other transfer to the guarded function is a tail call (`b`), the path where the
      guard switches nothing (DIT already set, or no FEAT_DIT), after which the wrapper runs
      nothing; the wrapper calls nothing else but DIT_HELPERS (`bl`);
    * no conditional branch leaves the wrapper (a conditional tail call), and it makes no
      indirect call or jump;
    * `set_dit` and `clear_dit` write PSTATE.DIT, `msr DIT, #1` and `msr DIT, #0`, once each:
      no branch, call or return before the write (a return there would skip it), and one
      straight line from it to their return;
    * nothing the guarded function reaches switches DIT.

    Functions are told by their whole paths, crate first (`is_fn`)."""
    for probe, guarded in DIT_PROBES.items():
        if probe not in funcs:
            c.errors.append(f"the DIT probe {probe} is missing")
            continue
        body = funcs[probe]
        labels = {m.group(1) for l in body if (m := LABEL.match(l))}
        # (line, op, kind) of each call and jump out of the wrapper, but to the helpers
        seq = []
        for n, line in enumerate(body):
            if c.p["indirect"].match(line):
                c.errors.append(f"{probe}: an indirect branch or call: {line.strip()}")
                continue
            m = c.p["cond"].match(line)
            if m:
                if m.group(2).split(",")[-1].strip() not in labels:
                    c.errors.append(f"{probe}: a conditional branch out of the wrapper: {line.strip()}")
                continue
            m = c.p["call"].match(line)
            if not m or (m.group(1) == "b" and m.group(2) in labels):
                continue
            op, target = m.group(1), m.group(2)
            if is_fn(target, SET_DIT):
                kind = "set"
            elif is_fn(target, CLEAR_DIT):
                kind = "clear"
            elif is_fn(target, guarded):
                kind = "work"
            elif op == "bl" and any(is_fn(target, h) for h in DIT_HELPERS):
                continue
            else:
                c.errors.append(f"{probe}: a call or jump it may not make: {line.strip()}")
                continue
            seq.append((n, op, kind))
        kinds = [(k, op) for _, op, k in seq]
        guarded_ok = [
            i
            for i in range(len(kinds) - 2)
            if kinds[i] == ("set", "bl") and kinds[i + 1] == ("work", "bl") and kinds[i + 2][0] == "clear"
        ]
        if len(guarded_ok) != 1:
            c.errors.append(f"{probe}: no set_dit, {guarded[-1]} and clear_dit in that order: {kinds}")
            continue
        i = guarded_ok[0]
        on, work, off = (n for n, _, _ in seq[i : i + 3])
        # every line from the switch on to the switch off, but the one call of the work
        breaks = [
            body[n].strip()
            for n in range(on + 1, off)
            if n != work and (LABEL.match(body[n]) or A64_BRANCH.match(body[n]))
        ]
        if breaks:
            c.errors.append(f"{probe}: not one straight line from set_dit to clear_dit: {breaks}")
        others = [k for j, k in enumerate(kinds) if j not in (i, i + 1, i + 2)]
        if any(k != ("work", "b") for k in others):
            c.errors.append(f"{probe}: calls outside the guarded sequence: {kinds}")
        if kinds[i + 2][1] == "bl":
            # clear_dit returns here: from it to a return, one straight line
            after = None
            for line in body[off + 1 :]:
                if A64_RET.match(line):
                    break
                if LABEL.match(line) or A64_BRANCH.match(line):
                    after = line.strip()
                    break
            else:
                after = "no return"
            if after:
                c.errors.append(f"{probe}: after clear_dit, not one straight line to a return: {after}")
        roots = [n for n in funcs if is_fn(n, guarded)]
        if len(roots) != 1:
            c.errors.append(f"{probe}: {len(roots)} functions are {guarded[-1]}")
            continue
        reached = c.walk(roots, lambda f, b: None)
        switches = sorted(n for n in reached if is_fn(n, SET_DIT) or is_fn(n, CLEAR_DIT))
        if switches:
            c.errors.append(f"{probe}: the guarded work reaches a DIT switch: {switches}")
    # the switches: one write of PSTATE.DIT each, then their return
    for path, bit in [(SET_DIT, 1), (CLEAR_DIT, 0)]:
        names = [n for n in funcs if is_fn(n, path)]
        if len(names) != 1:
            c.errors.append(f"{len(names)} functions are {path[-1]}")
            continue
        body = [l for l in funcs[names[0]] if l.strip() and not re.match(r"^\s+\.", l)]
        writes = [j for j, l in enumerate(body) if re.match(r"^\s+msr\s+dit\s*,", l, re.IGNORECASE)]
        # no transfer before the write, not even a return; none after it but returns, and one
        # of them: from the write, one straight line to the first return
        ok = (
            len(writes) == 1
            and re.match(rf"^\s+msr\s+dit\s*,\s*#{bit}\s*$", body[writes[0]], re.IGNORECASE)
            and not any(A64_BRANCH.match(l) for l in body[: writes[0]])
            and not any(A64_BRANCH.match(l) and not A64_RET.match(l) for l in body)
            and any(A64_RET.match(l) for l in body[writes[0] + 1 :])
        )
        if not ok:
            c.errors.append(
                f"{path[-1]}: not one write `msr DIT, #{bit}` on a straight line to its return: "
                f"{[l.strip() for l in body]}"
            )
    return len(DIT_PROBES)


def check(arch, text):
    """The errors and the report for the assembly `text`."""
    funcs = functions(text.splitlines(), arch)
    c = Checker(arch, funcs)
    if CONTROL not in funcs:
        return [f"the control {CONTROL} is missing"], []
    if not c.branches(funcs[CONTROL]):
        return ["the control shows no conditional branch: the check reads nothing"], []
    report = [f"the control has {len(c.branches(funcs[CONTROL]))} conditional branch(es)"]

    missing = [p for p in REQUIRED if p not in funcs]
    if missing:
        c.errors.append(f"missing probes: {missing}")
    probes = sorted(n for n in funcs if n.startswith("probe_") and n not in UNCHECKED)
    seen = c.walk(probes, within_budget)

    # (a ladder that is called but has no body in the file is reported by the walk)
    ladders = sorted(n for n in seen if is_fn(n, LADDER) and n in funcs)
    sizes = sorted(int(m.group(1), 16) if (m := LADDER_BITS.search(n)) else -1 for n in ladders)
    if sizes != LADDER_SIZES:
        c.errors.append(
            f"ladder instances of {sizes} bits reached, want one of each of {LADDER_SIZES}: {ladders}"
        )
    for ladder in ladders:
        if not [x for x in c.branches(funcs[ladder]) if x[3]]:
            c.errors.append(f"{ladder}: no loop branch")
    for probe, bits in LADDER_PROBES.items():
        if probe in funcs:  # (a missing one is reported above)
            mine = sorted(
                int(m.group(1), 16)
                for n in c.reached([probe])
                if is_fn(n, LADDER) and (m := LADDER_BITS.search(n))
            )
            if bits not in mine:
                c.errors.append(
                    f"{probe} reaches no {bits}-bit ladder instance (it reaches {mine})"
                )
    report.append(f"the ladder's instances of {sizes} bits, each with its loop branch")
    # The DIT wrappers aren't walked (they branch on feature detection), and on aarch64
    # check_dit follows their work without budgets: every instance of the guarded work must be
    # reached from the checked probes, so that its budget, and everything it calls, is checked.
    for probe, guarded in DIT_PROBES.items():
        unchecked = sorted(n for n in funcs if is_fn(n, guarded) and n not in seen)
        if unchecked:
            c.errors.append(
                f"{guarded[-1]}, guarded by {probe}, is not reached from the checked probes: "
                f"{unchecked}"
            )
    if arch == "aarch64":
        n = check_dit(c, funcs)
        report.append(f"{n} DIT wrappers call their guarded work between set_dit and clear_dit")
    # The functions checked are those whose assembly is in the file; an allowed call out of it
    # (EXTERNAL) is reported apart, unchecked.
    checked = sorted(n for n in seen if n in funcs)
    external = sorted(n for n in seen if n not in funcs and n in EXTERNAL)
    budgeted = sorted(f"{n} ({budget(n)[1]})" for n in checked if budget(n)[0] != (0, 0))
    report.append(f"{len(probes)} probes and {len(checked) - len(probes)} functions they call")
    report.append(f"allowed calls out of the file, not checked: {external or 'none'}")
    report.append(f"no conditional branch beyond these budgets: {budgeted}")
    report.append(f"every other function: none ({len(checked) - len(budgeted)} functions)")
    return c.errors, report


# The dudect harness's timer reads (rust/ct-tests/src/bin/dudect.rs, `cycles`), its timed call
# (`timed`, never inlined, one instance per operation), and any call or jump.
TIMER = {
    "x86_64": re.compile(r"^\s+rdtscp?$"),
    "aarch64": re.compile(r"^\s+mrs\s+x\d+,\s*cntvct_el0$", re.IGNORECASE),
}
# A generic instance (`_RI`) of the function (`Nv`) `timed` at the root of the crate `dudect`,
# by its mangled path: not a function of a module `dudect::timed`, whose path holds the same
# text (`Nt...5timed`).
TIMED = re.compile(r"^_RINvCs[0-9A-Za-z]+_6dudect5timed")
# Any call, whatever its operand (spaces in an address included); the one in a window must then
# name an instance of `timed`.
CALL = {
    "x86_64": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?callq?\s+(.+?)\s*$"),
    "aarch64": re.compile(r"^\s+(?:bl|blr(?:a[ab]z?)?)\s+(.+?)\s*$"),
}
JUMP = {
    "x86_64": re.compile(r"^\s+(?:(?:notrack|bnd)\s+)?(jmpq?|retq?)\b"),
    "aarch64": re.compile(r"^\s+(b|br|bra[ab]z?|ret|reta[ab])\b"),
}


def check_dudect(arch, text):
    """The errors and the report for the dudect binary's assembly. Each timed window, from a
    timer read to the next in the same function, must be one straight line holding one call,
    to an instance of `timed` (the operation it times): no other call, no basic block's label
    (only the `.Ltmp` labels of unwinding tables) and no branch or jump, so every path from
    the first read reaches the call and then the second read. Otherwise the compiler has moved
    the measured work out of the window, or around it, and the harness times something else."""
    funcs = functions(text.splitlines(), arch)
    c = Checker(arch, funcs)
    errors, windows, timed = [], 0, set()
    for f, body in funcs.items():
        reads = [i for i, line in enumerate(body) if TIMER[arch].match(line)]
        if len(reads) % 2:
            errors.append(f"{f}: {len(reads)} timer reads, not pairs of a start and an end")
            continue
        for start, end in zip(reads[0::2], reads[1::2]):
            windows += 1
            where = f"{f}: the timed window from its line {start} to {end}"
            lines = body[start + 1 : end]
            calls = [m.group(1) for line in lines if (m := CALL[arch].match(line))]
            breaks = [
                line.strip()
                for line in lines
                if (LABEL.match(line) and not line.startswith(".Ltmp"))
                or c.p["cond"].match(line)
                or JUMP[arch].match(line)
            ]
            if breaks:
                errors.append(f"{where} is not one straight line: {breaks}")
            if len(calls) != 1 or not TIMED.match(calls[0]):
                errors.append(f"{where} makes calls {calls}, not one call of `timed`")
            else:
                timed.add(calls[0])
    if not windows:
        errors.append("no timed window: no pair of timer reads in the file")
    return errors, [
        f"each of the {windows} timed windows is one straight line with one call, of `timed` "
        f"({len(timed)} instances)"
    ]


def build_dir(metadata):
    """Where cargo writes a build's assembly, from `cargo metadata`: the build directory
    (`build.build-dir`, Cargo 1.91 and later), which defaults to the target directory."""
    return metadata.get("build_directory") or metadata["target_directory"]


# Mangled names (v0) of the self-test's budgeted functions, as rustc writes them for ct-tests.
L384 = "_RINvNtNtCs1_8ct_tests2ct6ladder6ladderKj180_E"
L384B = "_RINvNtNtCs1_8ct_tests2ct6ladder6ladderKj180_EB6_"
L252 = "_RINvNtNtCs1_8ct_tests2ct6ladder6ladderKjfc_E"
L256 = "_RINvNtNtCs1_8ct_tests2ct6ladder6ladderKj100_E"
MONT = "_RNvMs0_NtNtCs1_8ct_tests2ct5fieldINtB5_4MontNtB5_6StarkPE"
POW_PUBLIC = MONT + "10pow_public"
POW2K = MONT + "5pow2k"
SQRT_RATIO = MONT + "10sqrt_ratio"
PERMUTE = "_RNvNtNtCs1_8ct_tests2ct8poseidon7permute"
# Items inside `prove_guarded`, whose names hold its path: a closure (`NC`), the closure of a
# generic instance (`NCI...E`) and a function defined in its body (`NvNv`).
CLOSURE = "_RNCNvNtNtCs1_8ct_tests2ct3vrf13prove_guarded0"
GENERIC_CLOSURE = "_RNCINvNtNtCs1_8ct_tests2ct3vrf13prove_guardedNtB8_8ProbeRngE0B8_"
INNER_FN = "_RNvNvNtNtCs1_8ct_tests2ct3vrf13prove_guarded6helper"
# Functions whose paths end as a budgeted one's, in another module (`ct_tests::other::poseidon`)
# and in another crate (`other::ct::poseidon`).
OTHER_MODULE_PERMUTE = "_RNvNtNtCs1_8ct_tests5other8poseidon7permute"
OTHER_CRATE_PERMUTE = "_RNvNtNtCs1_5other2ct8poseidon7permute"


def self_test():
    """Synthetic assembly: a clean file passes, and each fault fails."""
    syntax = {
        "x86_64": ("callq", "jne", "je", "jmp"),
        "aarch64": ("bl", "b.ne", "b.eq", "b"),
    }
    set_dit = "_RNvNtNtNtCs1_8ct_tests2ct3dit7aarch647set_dit"
    clear_dit = "_RNvNtNtNtCs1_8ct_tests2ct3dit7aarch649clear_dit"
    read_dit = "_RNvNtNtNtCs1_8ct_tests2ct3dit7aarch648read_dit"
    guarded = {
        "probe_dit_prove": "_RINvNtNtCs1_8ct_tests2ct3vrf13prove_guardedE",
        "probe_dit_key_from_bytes": "_RINvNtNtCs1_8ct_tests2ct6secret25key_from_bytes_be_guardedE",
        "probe_dit_key_from_rng": "_RINvNtNtCs1_8ct_tests2ct6secret20key_from_rng_guardedE",
    }
    counts = {}
    for arch, (call, back_op, fwd_op, tail) in syntax.items():
        comment = {"x86_64": "#", "aarch64": "//"}[arch]
        n = [0]

        def fn(name, back=0, fwd=0, calls=(), cond_calls=(), op=None, seq=(), raw=(), line=None):
            n[0] += 1
            lines = [f"\t.type\t{name},@function", f"{name}:", f".LBB{n[0]}_1:"]
            lines += [f"\t{call}\t{c}" for c in calls]
            lines += [f"\t{call if k == 'call' else tail}\t{c}" for k, c in seq]
            lines += list(raw)
            lines += [f"\t{fwd_op}\t{c}" for c in cond_calls]
            lines += [f"\t{op}\t.LBB{n[0]}_9"] if op else []
            lines += [line.format(end=f".LBB{n[0]}_9", start=f".LBB{n[0]}_1")] if line else []
            lines += [f"\t{back_op}\t.LBB{n[0]}_1"] * back
            lines += [f"\t{fwd_op}\t.LBB{n[0]}_9"] * fwd
            lines += [f".LBB{n[0]}_9:", "\tret", f".Lfunc_end{n[0]}:"]
            return lines

        def program(**change):
            spec = {p: {} for p in REQUIRED}
            spec[CONTROL] = {"fwd": 1}
            spec["probe_ct_mul"] = {"fwd": 1, "calls": [L384, POW_PUBLIC]}
            spec["probe_mul_public"] = {"calls": [L252]}
            spec["probe_permute"] = {"back": 5}
            spec["probe_sqrt_ratio"] = {"calls": [SQRT_RATIO]}
            # the ordinary probes of the DIT wrappers' work call it, as in ct-tests
            spec["probe_prove"] = {"calls": [guarded["probe_dit_prove"]]}
            spec["probe_key_from_bytes"] = {"calls": [guarded["probe_dit_key_from_bytes"]]}
            spec["probe_key_from_rng"] = {"calls": [guarded["probe_dit_key_from_rng"]]}
            spec[L384] = {"back": 1, "calls": ["_RP4Proj3add"]}
            spec[L252] = {"back": 1, "calls": ["_RP4Proj3add"]}
            spec["_RP4Proj3add"] = {}
            spec[POW_PUBLIC] = {"back": 1, "fwd": 1}
            spec[SQRT_RATIO] = {"back": 1, "calls": [POW_PUBLIC, POW2K]}
            spec[POW2K] = {"back": 1, "fwd": 1}
            # the DIT wrappers, as LLVM lays them out: a tail call where the guard switches
            # nothing, then the switch on, the work, and a tail call to the switch off
            for probe, work in guarded.items():
                spec[probe] = {
                    "seq": [("tail", work), ("call", set_dit), ("call", work), ("tail", clear_dit)]
                }
                spec[work] = {"calls": [L384]}  # a multiplication by the secret
            # prove also multiplies publicly (its own verification), as the real one does
            spec[guarded["probe_dit_prove"]] = {"calls": [L384, L252]}
            spec[set_dit] = {"raw": ["\tmsr\tDIT, #1"]}
            spec[clear_dit] = {"raw": ["\tmsr\tDIT, #0"]}
            spec[read_dit] = {"raw": ["\tmrs\tx8, DIT"]}
            for name, v in change.items():
                if v is None:
                    del spec[name]
                else:
                    spec[name] = v
            return "\n".join(line for name, v in spec.items() for line in fn(name, **v))

        cases = {
            "clean": ({}, True),
            "a data-dependent loop in the permutation": ({"probe_permute": {"back": 6}}, False),
            "a backward branch in a straight-line probe": ({"probe_fp_mul": {"back": 1}}, False),
            "a forward branch in the point addition": ({"_RP4Proj3add": {"fwd": 1}}, False),
            "a second forward branch in pow_public": ({POW_PUBLIC: {"back": 1, "fwd": 2}}, False),
            "a branch in the multiplication's setup": ({"probe_ct_mul": {"fwd": 2, "calls": [L384]}}, False),
            "the blinded multiplication probe removed": ({"probe_ct_mul": None}, False),
            "a ladder without its loop": ({L252: {"calls": ["_RP4Proj3add"]}}, False),
            "a called ladder without a body": ({L252: None}, False),
            "a call out of the file": ({"probe_fs_mul": {"calls": ["strlen"]}}, False),
            "memcpy, the one call out of the file allowed": (
                {"probe_fs_mul": {"calls": ["memcpy"]}},
                True,
            ),
            "a straight-line probe missing, the ladders intact": ({"probe_fp_mul": None}, False),
            "a call to a dot-prefixed function out of the file": (
                {"probe_fs_mul": {"calls": [".helper"]}},
                False,
            ),
            "a call to a branching dot-prefixed function": (
                {"probe_fs_mul": {"calls": [".helper"]}, ".helper": {"fwd": 1}},
                False,
            ),
            "a conditional tail call out of the file": (
                {"probe_ct_mul": {"cond_calls": ["strlen"], "calls": [L384]}},
                False,
            ),
            "a conditional tail call to a branching function": (
                {
                    "probe_ct_mul": {"cond_calls": ["_RX5other"], "calls": [L384]},
                    "_RX5other": {"fwd": 1},
                },
                False,
            ),
            "a control without its branch": ({CONTROL: {}}, False),
            "a 256-bit ladder in place of the 252-bit one": (
                {
                    "probe_mul_public": {"calls": [L256]},
                    L256: {"back": 1, "calls": ["_RP4Proj3add"]},
                },
                False,
            ),
            "two 384-bit ladders and no 252-bit one": (
                {
                    "probe_mul_public": {"calls": [L384B]},
                    L384B: {"back": 1, "calls": ["_RP4Proj3add"]},
                },
                False,
            ),
            "a call with a same-line comment to a branching function": (
                {"probe_fs_mul": {"raw": [f"\t{call}\t_RX5other {comment} the slow path"]}, "_RX5other": {"fwd": 1}},
                False,
            ),
            "a conditional branch with a same-line comment": (
                {"probe_fp_mul": {"line": f"\t{fwd_op}\t{{end}} {comment} cold"}},
                False,
            ),
            "the permutation, called, with its loops' branches": (
                {"probe_fs_mul": {"calls": [PERMUTE]}, PERMUTE: {"back": 5}},
                True,
            ),
            "a branch in a function whose mangled name holds a budgeted one's": (
                {"probe_fs_mul": {"calls": [PERMUTE.replace("7permute", "17permute_optimized")]},
                 PERMUTE.replace("7permute", "17permute_optimized"): {"back": 1}},
                False,
            ),
            "a branch in a closure of a budgeted function": (
                {"probe_fs_mul": {"calls": [CLOSURE]}, CLOSURE: {"fwd": 1}},
                False,
            ),
            "a branch in a closure of a generic budgeted function": (
                {"probe_fs_mul": {"calls": [GENERIC_CLOSURE]}, GENERIC_CLOSURE: {"fwd": 1}},
                False,
            ),
            "a branch in a function defined inside a budgeted function": (
                {"probe_fs_mul": {"calls": [INNER_FN]}, INNER_FN: {"fwd": 1}},
                False,
            ),
            "the blinded multiplication's probe reaching no ladder, the public one's both": (
                {
                    "probe_ct_mul": {"fwd": 1, "calls": [POW_PUBLIC]},
                    "probe_mul_public": {"calls": [L252, L384]},
                },
                False,
            ),
            "the blinded multiplication's probe reaching only the 252-bit ladder": (
                {"probe_ct_mul": {"fwd": 1, "calls": [L252, POW_PUBLIC]}},
                False,
            ),
            "prove reaching only the 252-bit ladder": (
                {guarded["probe_dit_prove"]: {"calls": [L252]}},
                False,
            ),
            "the key from bytes reaching only the 252-bit ladder": (
                {guarded["probe_dit_key_from_bytes"]: {"calls": [L252]}},
                False,
            ),
            "the key from the RNG reaching only the 252-bit ladder": (
                {guarded["probe_dit_key_from_rng"]: {"calls": [L252]}},
                False,
            ),
            "the public multiplication's probe reaching only the 384-bit ladder": (
                {"probe_mul_public": {"calls": [L384]}},
                False,
            ),
            # (the probe still reaches the ladders the work did, so only the work goes unchecked)
            "the guarded work over its budget, reached only through its DIT wrapper": (
                {
                    "probe_prove": {"calls": [L384, L252]},
                    guarded["probe_dit_prove"]: {"back": 1, "calls": [L384, L252]},
                },
                False,
            ),
            "the guarded work over its budget, reached from its probe": (
                {guarded["probe_dit_prove"]: {"back": 1, "calls": [L384, L252]}},
                False,
            ),
            "the permutation's loops in another module's function of the same name": (
                {
                    "probe_fs_mul": {"calls": [OTHER_MODULE_PERMUTE]},
                    OTHER_MODULE_PERMUTE: {"back": 5},
                },
                False,
            ),
            "the permutation's loops in another crate's function of the same path": (
                {
                    "probe_fs_mul": {"calls": [OTHER_CRATE_PERMUTE]},
                    OTHER_CRATE_PERMUTE: {"back": 5},
                },
                False,
            ),
        }
        work = guarded["probe_dit_prove"]
        if arch == "x86_64":
            got = ["\tmovq\t_RX5other@GOTPCREL(%rip), %r14", "\tcallq\t*%r14"]
            cases["a call through a GOT-loaded register to a branching function"] = (
                {"probe_fs_mul": {"raw": got}, "_RX5other": {"fwd": 1}},
                False,
            )
            load = "\tmovq\tmemcpy@GOTPCREL(%rip), %r14"
            cases["memcpy through a GOT-loaded register"] = (
                {"probe_fs_mul": {"raw": [load, "\tmovl\t$160, %edx", "\tcallq\t*%r14"]}},
                True,
            )
            cases["memcpy twice through a callee-saved register"] = (
                {"probe_fs_mul": {"raw": [load, "\tcallq\t*%r14", "\tmovq\t%rbx, %rsi", "\tcallq\t*%r14"]}},
                True,
            )
            cases["a GOT-loaded register overwritten before the call"] = (
                {"probe_fs_mul": {"raw": [load, "\tmovq\t%rax, %r14", "\tcallq\t*%r14"]}},
                False,
            )
            cases["a GOT-loaded register's low half overwritten before the call"] = (
                {"probe_fs_mul": {"raw": [load, "\tmovl\t$0, %r14d", "\tcallq\t*%r14"]}},
                False,
            )
            cases["a GOT-loaded register, then a label, then the call"] = (
                {"probe_fs_mul": {"raw": [load, ".LBB99_7:", "\tcallq\t*%r14"]}},
                False,
            )
            for what, ins in [
                ("cmpxchg, which writes %rax unnamed", "\tcmpxchgq\t%rdx, (%rdi)"),
                ("a one-operand multiply, which writes %rdx:%rax", "\tmulq\t%rcx"),
                ("a string move, which writes %rsi, %rdi and %rcx", "\trep\t\tmovsq"),
            ]:
                cases[f"{what}, between a GOT load into %rax and the call"] = (
                    {
                        "probe_fs_mul": {
                            "raw": ["\tmovq\tmemcpy@GOTPCREL(%rip), %rax", ins, "\tcallq\t*%rax"]
                        }
                    },
                    False,
                )
            cases["a caller-saved GOT-loaded register across a call"] = (
                {
                    "probe_fs_mul": {
                        "raw": [
                            "\tmovq\tmemcpy@GOTPCREL(%rip), %rax",
                            "\tcallq\t" + POW_PUBLIC,
                            "\tcallq\t*%rax",
                        ]
                    }
                },
                False,
            )
            cases["a call through a register not loaded from the GOT"] = (
                {"probe_fs_mul": {"raw": ["\tcallq\t*%r14"]}},
                False,
            )
            for what, ins in [
                ("a jump through a register", "\tjmpq\t*%rax"),
                ("a jump table", "\tjmpq\t*.LJTI0_0(,%rax,8)"),
                ("a call through memory", "\tcallq\t*8(%rdi)"),
                ("a call through the GOT out of the file", "\tcallq\t*strlen@GOTPCREL(%rip)"),
                ("a tail jump through the GOT out of the file", "\tjmpq\t*strlen@GOTPCREL(%rip)"),
                ("a notrack jump through a register", "\tnotrack\tjmpq\t*%rax"),
                ("a notrack call through a register", "\tnotrack callq\t*%rax"),
                ("a bnd jump through a register", "\tbnd\tjmp\t*%rcx"),
                ("a notrack jump table", "\tnotrack\tjmpq\t*.LJTI0_0(,%rax,8)"),
                ("an unsigned division", "\tdivq\t%rcx"),
                ("a signed division", "\tidivl\t%ecx"),
                ("a byte division", "\tdivb\t%cl"),
                ("an unsuffixed division", "\tdiv\t%rcx"),
            ]:
                cases[f"{what} in a straight-line probe"] = ({"probe_fs_mul": {"raw": [ins]}}, False)
            cases["a call through the GOT to a branching function"] = (
                {"probe_fs_mul": {"raw": ["\tcallq\t*_RX5other@GOTPCREL(%rip)"]}, "_RX5other": {"fwd": 1}},
                False,
            )
            cases["memcpy through the GOT"] = (
                {"probe_fs_mul": {"raw": ["\tcallq\t*memcpy@GOTPCREL(%rip)"]}},
                True,
            )
            cases["a bnd-prefixed direct call to a branching function"] = (
                {"probe_fs_mul": {"raw": ["\tbnd\tcallq\t_RX5other"]}, "_RX5other": {"fwd": 1}},
                False,
            )
            cases["a bnd-prefixed conditional branch in a straight-line probe"] = (
                {"probe_fp_mul": {"line": "\tbnd\tjne\t{end}"}},
                False,
            )
            cases["a floating-point division (not an integer one)"] = (
                {"probe_fs_mul": {"raw": ["\tdivsd\t%xmm1, %xmm0"]}},
                True,
            )
            for op in ("loop", "loope", "loopne", "jrcxz", "jecxz"):
                cases[f"a {op} in a straight-line probe"] = ({"probe_fp_mul": {"op": op}}, False)
                cases[f"a backward {op} in a straight-line probe"] = (
                    {"probe_fp_mul": {"line": f"\t{op}\t{{start}}"}},
                    False,
                )
        if arch == "aarch64":
            cases["a DIT wrapper calling its work before set_dit"] = (
                {"probe_dit_prove": {"seq": [("call", work), ("call", set_dit), ("tail", clear_dit)]}},
                False,
            )
            cases["a DIT wrapper without clear_dit"] = (
                {"probe_dit_prove": {"seq": [("call", set_dit), ("call", work)]}},
                False,
            )
            cases["a DIT wrapper tail-calling its work after set_dit"] = (
                {"probe_dit_prove": {"seq": [("call", set_dit), ("tail", work), ("tail", clear_dit)]}},
                False,
            )
            cases["a DIT wrapper calling its work after clear_dit too"] = (
                {
                    "probe_dit_prove": {
                        "seq": [("call", set_dit), ("call", work), ("call", clear_dit), ("call", work)]
                    }
                },
                False,
            )
            cases["guarded work that switches DIT off"] = ({work: {"calls": [clear_dit]}}, False)
            straight = [("call", set_dit), ("call", work), ("tail", clear_dit)]
            for what, raw_at, line in [
                ("a conditional return between the work and clear_dit", 2, "\tcbz\tw0, .LBB9_9"),
                ("a label between set_dit and the work", 1, ".LBB9_8:"),
                ("a return between the work and clear_dit", 2, "\tret"),
                ("an indirect branch between the work and clear_dit", 2, "\tbr\tx16"),
                ("an authenticated return between the work and clear_dit", 2, "\tretab"),
                ("an authenticated branch between set_dit and the work", 1, "\tbraaz\tx17"),
                ("an indirect call between the work and clear_dit", 2, "\tblr\tx8"),
                ("a call to another function between set_dit and the work", 1, "\tbl\tmemcpy"),
            ]:
                seq = [("tail", work)] + straight
                lines = []
                for j, (k, t) in enumerate(seq):
                    if j == raw_at + 1:
                        lines.append(line)
                    lines.append(f"\t{'bl' if k == 'call' else 'b'}\t{t}")
                cases[f"a DIT wrapper with {what}"] = ({"probe_dit_prove": {"raw": lines}}, False)
            cases["a DIT wrapper missing"] = ({"probe_dit_key_from_rng": None}, False)
            # the wrapper outside its guarded sequence
            seq = lambda *lines: {"probe_dit_prove": {"raw": [f"\t{op}\t{t}" for op, t in lines]}}
            cases["a DIT wrapper reading DIT first, as the guard does"] = (
                seq(("bl", read_dit), ("b", work), ("bl", set_dit), ("bl", work), ("b", clear_dit)),
                True,
            )
            cases["a DIT wrapper returning after a call of clear_dit"] = (
                seq(("b", work), ("bl", set_dit), ("bl", work), ("bl", clear_dit), ("ret", "")),
                True,
            )
            cases["a DIT wrapper tail-calling its work after a call of clear_dit"] = (
                seq(("bl", set_dit), ("bl", work), ("bl", clear_dit), ("b", work)),
                False,
            )
            cases["a DIT wrapper with a conditional tail call of its work after clear_dit"] = (
                seq(("bl", set_dit), ("bl", work), ("bl", clear_dit), ("cbz", f"w0, {work}")),
                False,
            )
            cases["a DIT wrapper with a conditional tail call of its work before set_dit"] = (
                seq(("tbnz", f"w0, #0, {work}"), ("bl", set_dit), ("bl", work), ("b", clear_dit)),
                False,
            )
            cases["a DIT wrapper calling another function after clear_dit"] = (
                seq(("bl", set_dit), ("bl", work), ("bl", clear_dit), ("bl", "_secret_helper")),
                False,
            )
            cases["a DIT wrapper calling another function before set_dit"] = (
                seq(("bl", "_RX5other"), ("b", work), ("bl", set_dit), ("bl", work), ("b", clear_dit)),
                False,
            )
            cases["a DIT wrapper calling a closure of its work"] = (
                seq(("bl", set_dit), ("bl", work.replace("_RINv", "_RNCINv") + "0"), ("b", clear_dit)),
                False,
            )
            cases["a DIT wrapper with an indirect call before set_dit"] = (
                seq(("blr", "x8"), ("b", work), ("bl", set_dit), ("bl", work), ("b", clear_dit)),
                False,
            )
            cases["a DIT wrapper with a return through x8"] = (
                seq(("b", work), ("bl", set_dit), ("bl", work), ("bl", clear_dit), ("ret", "x8")),
                False,
            )
            # the switches themselves
            cases["set_dit without its write of DIT"] = ({set_dit: {}}, False)
            cases["clear_dit writing DIT = 1"] = ({clear_dit: {"raw": ["\tmsr\tDIT, #1"]}}, False)
            cases["set_dit writing DIT twice"] = ({set_dit: {"raw": ["\tmsr\tDIT, #1", "\tmsr\tDIT, #0"]}}, False)
            cases["set_dit with a branch"] = ({set_dit: {"raw": ["\tmsr\tDIT, #1"], "fwd": 1}}, False)
            cases["clear_dit calling another function"] = (
                {clear_dit: {"raw": ["\tmsr\tDIT, #0", "\tbl\tmemcpy"]}},
                False,
            )
            cases["set_dit missing"] = ({set_dit: None}, False)
            cases["set_dit's write in lower case"] = ({set_dit: {"raw": ["\tmsr\tdit, #1"]}}, True)
            cases["set_dit returning before its write"] = (
                {set_dit: {"raw": ["\tret", "\tmsr\tDIT, #1"]}},
                False,
            )
            cases["clear_dit returning before its write, authenticated"] = (
                {clear_dit: {"raw": ["\tretab", "\tmsr\tDIT, #0"]}},
                False,
            )
            # a switch of another module whose path ends as set_dit's, in place of set_dit
            other_set_dit = "_RNvNtNtNtCs1_8ct_tests5other3dit7aarch647set_dit"
            cases["a DIT wrapper switching on with another module's set_dit"] = (
                {
                    **seq(("b", work), ("bl", other_set_dit), ("bl", work), ("b", clear_dit)),
                    other_set_dit: {"raw": ["\tmsr\tDIT, #1"]},
                    set_dit: None,
                },
                False,
            )
        if arch == "aarch64":
            for ins in [
                "\tblr\tx8",
                "\tbr\tx16",
                "\tblraa\tx8, x9",
                "\tblraaz\tx8",
                "\tblrab\tx8, x9",
                "\tblrabz\tx8",
                "\tbraa\tx16, x17",
                "\tbraaz\tx16",
                "\tbrab\tx16, x17",
                "\tbrabz\tx16",
            ]:
                cases[f"an indirect {ins.split()[0]} in a straight-line probe"] = (
                    {"probe_fs_mul": {"raw": [ins]}},
                    False,
                )
            cases["a call through the GOT (an indirect blr) in a straight-line probe"] = (
                {
                    "probe_fs_mul": {
                        "raw": ["\tadrp\tx8, :got:memcpy", "\tldr\tx8, [x8, :got_lo12:memcpy]", "\tblr\tx8"]
                    }
                },
                False,
            )
            # `#` starts an immediate on aarch64, not a comment
            cases["a tbz on an immediate bit in a straight-line probe"] = (
                {"probe_fp_mul": {"line": "\ttbz\tw0, #3, {end}"}},
                False,
            )
            cases["a call after an immediate operand"] = (
                {"probe_fs_mul": {"raw": ["\tmov\tx0, #1", f"\t{call}\t_RX5other"]}, "_RX5other": {"fwd": 1}},
                False,
            )
            for what, ins in [
                ("a return through x8", "\tret\tx8"),
                ("an unsigned division", "\tudiv\tx0, x1, x2"),
                ("a signed division", "\tsdiv\tw0, w1, w2"),
            ]:
                cases[f"{what} in a straight-line probe"] = ({"probe_fs_mul": {"raw": [ins]}}, False)
            cases["a return through x30, written out"] = ({"probe_fs_mul": {"raw": ["\tret\tx30"]}}, True)
            cases["a bc.cond branch (FEAT_HBC) in a straight-line probe"] = (
                {"probe_fp_mul": {"op": "bc.ne"}},
                False,
            )
        counts[arch] = sum(not ok for _, ok in cases.values())
        for what, (change, ok) in cases.items():
            errors, _ = check(arch, program(**change))
            if (not errors) != ok:
                sys.exit(f"FAIL: self-test, {arch}, {what}: {errors or 'passed'}")
            if VERBOSE:
                print(f"{arch}, {what}: {errors or 'passed'}")
        # An allowed call out of the file is reported apart: the other lines of the report,
        # the counts of functions checked included, are the clean file's.
        apart = "allowed calls out of the file, not checked: "
        _, clean = check(arch, program())
        _, ext = check(arch, program(probe_fs_mul={"calls": ["memcpy"]}))
        same = [r for r in ext if not r.startswith(apart)] == [
            r for r in clean if not r.startswith(apart)
        ]
        if not same or apart + "none" not in clean or apart + "['memcpy']" not in ext:
            sys.exit(f"FAIL: self-test, {arch}, the report of memcpy: {clean} then {ext}")
    # The dudect harness's timed windows.
    for arch, (call, *_) in syntax.items():
        comment = {"x86_64": "#", "aarch64": "//"}[arch]
        timer = {
            "x86_64": ["\tlfence", "\trdtsc", "\tlfence"],
            "aarch64": ["\tisb", "\tmrs\tx19, CNTVCT_EL0"],
        }[arch]
        other = {"x86_64": "\tmovq\t%rax, %rbx", "aarch64": "\tmov\tx0, x1"}[arch]

        def harness(*windows, extra=()):
            lines = ["\t.type\tmain,@function", "main:"]
            for w in windows:
                lines += timer + list(w) + timer
            lines += list(extra) + ["\tret", ".Lfunc_end0:"]
            return "\n".join(lines)

        work = "_RINvCs1_6dudect5timedNCNvB2_4mains_0EB2_"
        jump = {"x86_64": "\tjne\t.LBB0_5", "aarch64": "\tcbz\tx0, .LBB0_5"}[arch]
        indirect = {"x86_64": "\tcallq\t*(%rax, %rcx, 8)", "aarch64": "\tblraaz\tx8"}[arch]
        dudect_cases = {
            "each window calls `timed`": (
                harness([f"\t{call}\t{work}"], [other, ".Ltmp4:", f"\t{call}\t{work}B {comment} the work"]),
                True,
            ),
            "a window that calls nothing (the work moved out of it)": (
                harness([f"\t{call}\t{work}"], [other], extra=[f"\t{call}\t{work}"]),
                False,
            ),
            "a window whose only call is unrelated, the timed call after it": (
                harness([f"\t{call}\tother_op"], extra=[f"\t{call}\t{work}"]),
                False,
            ),
            "a window whose call is to a function of a module `timed`": (
                harness(["\t" + call + "\t_RNvNtCs1_6dudect5timed5other"], extra=[f"\t{call}\t{work}"]),
                False,
            ),
            "a window with a second call": (
                harness([f"\t{call}\t{work}", f"\t{call}\tother_op"]),
                False,
            ),
            "a window with an indirect call, its operand spaced, before the timed call": (
                harness([indirect, f"\t{call}\t{work}"]),
                False,
            ),
            "a window whose one call is indirect": (harness([indirect]), False),
            "a branch that skips the timed call": (
                harness([jump, f"\t{call}\t{work}", ".LBB0_5:"]),
                False,
            ),
            "a window whose only call is in a comment": (
                harness([f"\t{call}\t{work}"], [f"{other} {comment} {call} {work}"]),
                False,
            ),
            "an unpaired timer read": (harness([f"\t{call}\t{work}"], extra=timer), False),
            "no timed window": (harness(extra=[f"\t{call}\t{work}"]), False),
        }
        for what, (text, ok) in dudect_cases.items():
            errors, _ = check_dudect(arch, text)
            if (not errors) != ok:
                sys.exit(f"FAIL: self-test, dudect, {arch}, {what}: {errors or 'passed'}")
        counts[arch] += sum(not ok for _, ok in dudect_cases.values())
    # Where the assembly is: the build directory, which defaults to the target directory.
    for metadata, want in [
        ({"target_directory": "/t", "build_directory": "/b"}, "/b"),
        ({"target_directory": "/t", "build_directory": "/t"}, "/t"),
        ({"target_directory": "/t"}, "/t"),
    ]:
        if build_dir(metadata) != want:
            sys.exit(f"FAIL: self-test, the build directory of {metadata}: {build_dir(metadata)}")
    faults = ", ".join(f"{n} on {arch}" for arch, n in counts.items())
    print(f"ok: self-test: a clean file passes, and each fault fails ({faults})")


def main():
    args = sys.argv[1:]
    if args == ["--self-test"]:
        self_test()
        return
    if args == ["--build-dir"]:
        print(build_dir(json.load(sys.stdin)))
        return
    dudect = args[:1] == ["--dudect"]
    if dudect:
        args = args[1:]
    if len(args) != 2 or args[0] not in ARCH:
        sys.exit(__doc__)
    with open(args[1]) as f:
        text = f.read()
    errors, report = (check_dudect if dudect else check)(args[0], text)
    for e in errors:
        print("FAIL:", e)
    if errors:
        sys.exit(1)
    for r in report:
        print("ok:", r)


if __name__ == "__main__":
    main()
