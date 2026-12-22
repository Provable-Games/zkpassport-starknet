#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Make a Garaga BN254 Honk verifier acceptable to Starknet's declare check.

Since 2026-12-03 the sequencer refuses a class whose bytecode holds an `ap += <immediate>` with an
immediate above 2^27 ("The compiled class exceeds a supported limit"). It decodes constant data as
if it were code, and a few limbs of Garaga's `precomputed_lines` happen to read as one. The
coefficients are only used modulo the BN254 prime p, so this stores such a coefficient as
`value + k*p` instead: the same field element in other limbs.

  declarable.py fix <honk_verifier_constants.cairo>       rewrite the coefficients (idempotent)
  declarable.py check <*.compiled_contract_class.json>... run the sequencer's check on built classes

Check: validate_compiled_class in starkware-libs/sequencer, crates/apollo_compile_to_casm.
"""
import json
import re
import sys

P = 0x30644E72E131A029B85045B68181585D97816A916871CA8D3C208C16D87CFD47
MAX_AP_UPDATE = 1 << 27
LIMB = 96
U288 = re.compile(r"u288 \{\s*limb0: (0x[0-9a-f]+),\s*limb1: (0x[0-9a-f]+),\s*limb2: (0x[0-9a-f]+),\s*\}")


def decode(word):
    """(has an immediate, is `ap += op1`) of an instruction, None if `word` is not one.

    `decode_instruction` of cairo-vm 4.0.2.
    """
    if word >= 1 << 128:
        return None
    off0, off1, off2 = (((word >> shift) & 0xFFFF) - 0x8000 for shift in (0, 16, 32))
    flags = word >> 48
    dst, op0, op1 = flags & 1, (flags >> 1) & 1, (flags >> 2) & 7
    res, pc, ap, opcode = (flags >> 5) & 3, (flags >> 7) & 7, (flags >> 10) & 3, (flags >> 12) & 7
    extension = word >> 63
    if op1 not in (0, 1, 2, 4) or pc not in (0, 1, 2, 4) or opcode not in (0, 1, 2, 4):
        return None
    if res == 3 or (pc == 4 and res != 0) or extension > 3:
        return None
    if extension in (1, 2) and not (
        opcode == 0 and op1 in (2, 4) and res == 0 and pc == 0 and ap in (0, 2)
    ):
        return None
    if extension == 3 and not (
        res in (1, 2) and op1 != 0 and pc == 0 and opcode == 4 and ap in (0, 2)
    ):
        return None
    if ap == 3 or (opcode == 1 and ap != 0):
        return None
    if opcode == 1 and (off0, off1, dst, op0) != (0, 1, 0, 0):
        return None
    if opcode == 2 and (off0, off2, dst, op1, res, pc) != (-2, -1, 1, 2, 0, 1):
        return None
    return op1 == 1, ap == 1


def refused(word, following):
    return decode(word) == (True, True) and following > MAX_AP_UPDATE


def check(bytecode):
    """The word indices the sequencer refuses, decoding linearly from the start as it does."""
    hits, index = [], 0
    while index < len(bytecode):
        decoded = decode(bytecode[index])
        if decoded is None:
            index += 1
            continue
        if index + 1 < len(bytecode) and refused(bytecode[index], bytecode[index + 1]):
            hits.append(index)
        index += 2 if decoded[0] else 1
    return hits


def limbs(value):
    return [(value >> (LIMB * i)) & ((1 << LIMB) - 1) for i in range(3)]


def fix(path):
    source = open(path).read()
    start = source.index("pub const precomputed_lines")
    head, lines = source[:start], source[start:]
    original = [
        sum(int(limb, 16) << (LIMB * i) for i, limb in enumerate(match.groups()))
        for match in U288.finditer(lines)
    ]
    values = list(original)

    # Whichever word decoding starts from, no two neighbouring limbs may read as a refused update.
    def bad(i):
        window = [limb for value in values[max(i - 1, 0) : i + 2] for limb in limbs(value)]
        return any(refused(a, b) for a, b in zip(window, window[1:]))

    for i in range(len(values)):
        k = 0
        while bad(i):
            k += 1
            values[i] = original[i] % P + k * P
            assert values[i] < 1 << (LIMB * 3), "does not fit a u288"
    assert not any(map(bad, range(len(values))))
    assert all((a - b) % P == 0 for a, b in zip(values, original))

    changed = iter(zip(values, original))

    def rewrite(match):
        value, before = next(changed)
        text = match.group(0)
        if value == before:
            return text
        for old, new in zip(match.groups(), limbs(value)):
            text = text.replace(old, hex(new), 1)
        return text

    open(path, "w").write(head + U288.sub(rewrite, lines))
    print(f"{path}: {sum(a != b for a, b in zip(values, original))} of {len(values)} rewritten")


def main():
    if len(sys.argv) < 3 or sys.argv[1] not in ("fix", "check"):
        sys.exit(__doc__)
    if sys.argv[1] == "fix":
        return fix(sys.argv[2])
    failed = False
    for path in sys.argv[2:]:
        with open(path) as file:
            bytecode = [int(word, 16) for word in json.load(file)["bytecode"]]
        hits = check(bytecode)
        failed |= bool(hits)
        print(f"{path}: {len(bytecode)} felts, {f'REFUSED at {hits}' if hits else 'ok'}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
