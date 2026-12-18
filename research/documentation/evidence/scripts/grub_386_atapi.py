"""Replace the GRUB4DOS 0.4.4 real-mode ATAPI BSWAP with 386 code.

Only the private VM boot disk is changed. Validate exact binary, relocated
real-mode behavior, flags and registers before installing into its FAT16 file.
"""
from pathlib import Path
import hashlib, json, random, struct, sys
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'xp486-cpuid/tools/python'))
from capstone import Cs, CS_ARCH_X86, CS_MODE_16
from unicorn import Uc, UC_ARCH_X86, UC_MODE_16, UC_HOOK_CODE
from unicorn.x86_const import *

SOURCE = ROOT.parent / 'xp486-cpuid/emulator/grub4dos044/grub4dos-0.4.4/grldr'
EXPECTED = '124988a6091248111f5d372ad210f21250a42cfd05d9d6366be28347b6368675'
BASE, SITE, CAVE = 0x2a70, 0x4759, 0x2a80
# pushf; xchg dl,dh; ror edx,16; xchg dl,dh; popf; ret
HELPER = bytes.fromhex('9c86f266c1ca1086f29dc3')
PATCH = b'\xe8' + struct.pack('<h', CAVE - SITE - 3)

def validate(original, patched):
    md = Cs(CS_ARCH_X86, CS_MODE_16)
    ops = list(md.disasm(HELPER, 0x10))
    assert sum(i.size for i in ops) == len(HELPER)
    assert [i.mnemonic for i in ops] == ['pushf', 'xchg', 'ror', 'xchg', 'popf', 'ret']
    rng = random.Random(38640)
    regs = [UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX,
            UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP]
    samples = [0, 1, 16, 0xff, 0x100, 0xffff, 0x10000,
               0x12345678, 0x80000000, 0xffffffff]
    samples += [rng.getrandbits(32) for _ in range(256)]
    count = 0
    for segment in [0x1000, 0x7000]:
        cpu = Uc(UC_ARCH_X86, UC_MODE_16)
        linear = segment << 4
        cpu.mem_map(linear, 0x10000)
        cpu.mem_write(linear, bytes(patched[BASE:BASE + 0x3000]))
        cpu.mem_map(0x90000, 0x10000)
        end = linear + SITE - BASE + 8 # after the 4-byte ATAPI LBA store
        def stop_at_end(uc, address, size, data):
            if address == end:
                uc.emu_stop()
        cpu.hook_add(UC_HOOK_CODE, stop_at_end)
        for value in samples:
            values = [rng.getrandbits(32) for _ in regs]
            flags = 2 | (rng.getrandbits(16) & 0xed5) # arithmetic, IF, DF
            for reg, v in zip(regs, values): cpu.reg_write(reg, v)
            cpu.reg_write(UC_X86_REG_CS, segment)
            cpu.reg_write(UC_X86_REG_DS, segment)
            cpu.reg_write(UC_X86_REG_SS, 0x9000)
            cpu.reg_write(UC_X86_REG_SP, 0xf000)
            cpu.reg_write(UC_X86_REG_EDX, value)
            cpu.reg_write(UC_X86_REG_EFLAGS, flags)
            before_flags = cpu.reg_read(UC_X86_REG_EFLAGS)
            cpu.emu_start(linear + SITE - BASE, end + 1, count=30)
            assert cpu.reg_read(UC_X86_REG_IP) == SITE - BASE + 8
            expected = int.from_bytes(value.to_bytes(4, 'little'), 'big')
            assert cpu.reg_read(UC_X86_REG_EDX) == expected
            assert bytes(cpu.mem_read(linear + 0x22fa, 4)) == value.to_bytes(4, 'big')
            assert cpu.reg_read(UC_X86_REG_EFLAGS) == before_flags
            assert cpu.reg_read(UC_X86_REG_SP) == 0xf000
            assert [cpu.reg_read(reg) for reg in regs] == values
            count += 1
    assert patched[:CAVE] == original[:CAVE]
    assert patched[CAVE + len(HELPER):SITE] == original[CAVE + len(HELPER):SITE]
    assert patched[SITE + 3:] == original[SITE + 3:]
    return count, [f'{i.mnemonic} {i.op_str}'.strip() for i in ops]

def install(patched):
    path = ROOT / 'vm/original-386/boot-cd-classic.img'
    disk = bytearray(path.read_bytes())
    backup = path.with_name('boot-cd-before-386-bswap.img')
    start = struct.unpack_from('<I', disk, 454)[0]
    bpb = start * 512
    assert struct.unpack_from('<H', disk, bpb + 11)[0] == 512
    spc, fats = disk[bpb + 13], disk[bpb + 16]
    reserved = struct.unpack_from('<H', disk, bpb + 14)[0]
    entries = struct.unpack_from('<H', disk, bpb + 17)[0]
    spf = struct.unpack_from('<H', disk, bpb + 22)[0]
    fat = (start + reserved) * 512
    directory = (start + reserved + fats * spf) * 512
    data_sector = start + reserved + fats * spf + (entries * 32 + 511) // 512
    found = {}
    for i in range(entries):
        offset = directory + i * 32
        name = bytes(disk[offset:offset + 11])
        if name not in [b'GRLDR      ', b'MENU    LST']: continue
        cluster = struct.unpack_from('<H', disk, offset + 26)[0]
        size = struct.unpack_from('<I', disk, offset + 28)[0]
        chain = []
        while cluster < 0xfff8:
            assert 2 <= cluster < 0xfff0 and cluster not in chain
            chain.append(cluster)
            cluster = struct.unpack_from('<H', disk, fat + cluster * 2)[0]
        pieces = [(data_sector + (c - 2) * spc) * 512 for c in chain]
        content = b''.join(disk[p:p + spc * 512] for p in pieces)[:size]
        found[name] = (offset, pieces, content)
    offset, pieces, current = found[b'GRLDR      ']
    assert hashlib.sha256(current).hexdigest() == EXPECTED
    assert len(current) == len(patched)
    if not backup.exists(): backup.write_bytes(disk)
    for i, p in enumerate(pieces):
        chunk = patched[i * spc * 512:(i + 1) * spc * 512]
        disk[p:p + len(chunk)] = chunk
    menu = b'''timeout 0
default 0
title Windows NT 4 - 386 ATAPI boot
cdrom --init
echo ATAPI initialization finished
map --hook
echo INT13 hook installed
root (cd0)
echo CD root read OK
chainloader (cd0)
echo El Torito boot image loaded
boot
'''
    offset, pieces, old_menu = found[b'MENU    LST']
    assert len(pieces) == 1 and len(menu) <= spc * 512
    disk[pieces[0]:pieces[0] + spc * 512] = menu.ljust(spc * 512, b'\0')
    struct.pack_into('<I', disk, offset + 28, len(menu))
    path.write_bytes(disk)
    return path, backup, hashlib.sha256(disk).hexdigest(), menu.decode()

def main():
    original = SOURCE.read_bytes()
    assert hashlib.sha256(original).hexdigest() == EXPECTED
    assert original[BASE:BASE + 10] == bytes.fromhex('0c0000e0473444530100')
    assert original[CAVE:CAVE + 12] == bytes(12) # reserved header area
    assert original[SITE:SITE + 8] == bytes.fromhex('660fca668916fa22')
    patched = bytearray(original)
    patched[CAVE:CAVE + len(HELPER)] = HELPER
    patched[SITE:SITE + 3] = PATCH
    count, ops = validate(original, patched)
    out = ROOT / 'bootloader-386'; out.mkdir(exist_ok=True)
    (out / 'grldr').write_bytes(patched)
    path, backup, disk_sha, menu = install(patched)
    report = {'original_sha256': EXPECTED,
              'patched_sha256': hashlib.sha256(patched).hexdigest(),
              'site_file_offset': SITE, 'int13_handler_file_offset': BASE,
              'helper_file_offset': CAVE, 'original': '660fca',
              'replacement': PATCH.hex(), 'helper': HELPER.hex(),
              'helper_instructions': ops, 'real_mode_cases_passed': count,
              'checks': ['32-bit byte reversal', 'ATAPI big-endian LBA store',
                         'all other general registers preserved', 'flags preserved',
                         'stack balanced', 'two relocated CS segments'],
              'disk': str(path), 'backup': str(backup), 'disk_sha256': disk_sha,
              'menu': menu, 'iso_modified': False,
              'scope': 'ATAPI read_atapi BSWAP only; not a full GRUB or NT4 CPU audit'}
    (ROOT / 'reports/grub-386-atapi.json').write_text(json.dumps(report, indent=2))
    print('Passed', count, 'real-mode semantic cases; updated', path)

if __name__ == '__main__': main()
