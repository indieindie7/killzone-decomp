# scriptbinds.py: list the engine classes' script methods straight from the main ELF.
# Every reflected class registers its methods with calls of 0x00182b48: a2 = method name, and an 8-byte
# {s16 this_delta, s16 vtable_index (-1 = not virtual), u32 function} member pointer copied to the stack. The class name
# is the first string the caller of the registering function loads (a1 of 0x00180920).
# Only names, addresses and the registering function are printed; you need your own SCUS_974.02.
# usage: py -3 -I tools/scriptbinds.py <SCUS_974.02> > ghidra/methods_SCUS.tsv
import struct
import sys

TEXT, TEXT_END, BASE = 0x140000, 0x513340, 0x140000 - 0x1000
DATA, DATA_END = 0x513380, 0x55a674
ADD_METHOD = 0x182b48

elf = open(sys.argv[1], 'rb').read()


def word(a): return struct.unpack_from('<I', elf, a - BASE)[0]
def s16(x): return x - 0x10000 if x & 0x8000 else x


def text(a):
    if a is None or not DATA <= a < DATA_END: return None
    s = elf[a - BASE:elf.find(b'\0', a - BASE)]
    return s.decode('ascii') if 0 < len(s) < 64 and all(32 <= c < 127 for c in s) else None


def step(p, reg, member):
    i = word(p)
    op, rs, rt, rd, im = i >> 26, (i >> 21) & 31, (i >> 16) & 31, (i >> 11) & 31, s16(i & 0xffff)
    if op == 15: reg[rt] = (i & 0xffff) << 16                                        # lui
    elif op == 9: reg[rt] = reg[rs] + im if reg.get(rs) is not None else None        # addiu
    elif op in (27, 55):                                                             # ldr / ld: the member pointer
        if reg.get(rs) is not None: member[0] = reg[rs] + im
        if op == 55: reg[rt] = None
    elif op == 0 and (i & 63) in (0x21, 0x25, 0x2d):                                 # register moves
        reg[rd] = reg.get(rs) if rt == 0 else reg.get(rt) if rs == 0 else None
    elif op in (32, 33, 35, 36, 37): reg[rt] = None
    elif op == 0 and rd: reg[rd] = None


found, starts, calls = [], [TEXT], []
reg, member, p = {0: 0}, [None], TEXT
while p < TEXT_END:
    i = word(p)
    if i >> 26 == 3:                                                                 # jal, with its delay slot
        step(p + 4, reg, member)
        target = (i & 0x3ffffff) << 2
        calls.append((p, target))
        name, m = text(reg.get(6)), member[0]
        if target == ADD_METHOD and name and m and DATA <= m < DATA_END - 8:
            head, func = word(m), word(m + 4)
            if head == 0xffff0000 and TEXT <= func < TEXT_END: found.append((p, name, func))
        member[0] = None
        for r in list(range(1, 16)) + [24, 25]: reg[r] = None
        p += 8
        continue
    if i == 0x03e00008:                                                              # jr ra: next function
        step(p + 4, reg, member)
        reg, member, p = {0: 0}, [None], p + 8
        while p < TEXT_END and word(p) == 0: p += 4
        starts.append(p)
        continue
    step(p, reg, member)
    p += 4


def owner(a):
    lo, hi = 0, len(starts)
    while hi - lo > 1:
        mid = (lo + hi) // 2
        lo, hi = (mid, hi) if starts[mid] <= a else (lo, mid)
    return starts[lo]


def class_name(registrar):
    for a, t in calls:
        if t != registrar: continue
        hi = {}
        for q in range(owner(a), a, 4):
            i = word(q)
            if i >> 26 == 15: hi[(i >> 16) & 31] = (i & 0xffff) << 16
            elif i >> 26 == 9 and (i >> 21) & 31 in hi:
                s = text(hi[(i >> 21) & 31] + s16(i & 0xffff))
                if s: return s
    return '?'


classes = {r: class_name(r) for r in {owner(a) for a, _, _ in found}}
print('# function\tclass\tmethod\tregistered_by')
for a, name, func in sorted(found, key=lambda f: (classes[owner(f[0])], f[2])):
    print('%08x\t%s\t%s\t%08x' % (func, classes[owner(a)], name, owner(a)))
