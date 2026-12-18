"""Bypass only NT4 SETUPLDR's explicit pre-486 rejection in a separate ISO.

CPU detection remains intact. This does not emulate missing CPU instructions.
The ISO is copied byte for byte, then changed at exactly one file byte.
"""
from pathlib import Path
import hashlib, io, json, struct, sys
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / 'xp486-cpuid/tools/python'))
import pycdlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE
from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_EIP

SOURCE = ROOT.parent / 'WinNT4EN_SP6.NT4ALIVE.iso'
DEST = ROOT.parent / 'Windows NT 4.0 - 386 installer experimental.iso'
SOURCE_SHA = 'e2717fd1182c7a00c32001ebb0f769b49fdf66a72a2b3984c2198ad4de719a2a'
LOADER_SHA = '6deac0e2c9e5be5b0f779c07327d27b347620159089a539c1dde446b3fe31a4c'
SITE = 0x17e2b
CONTEXT = bytes.fromhex('e8975a000084c0740d686d230000e8e32d000083c404')

def digest(path):
    with path.open('rb') as f: return hashlib.file_digest(f, 'sha256').hexdigest()

def test_branch(original, patched):
    results = []
    for label, payload in [('original', original), ('patched', patched)]:
        for al in [0, 1]: # the detector returns 0 on >=486 and 1 on 386
            cpu = Uc(UC_ARCH_X86, UC_MODE_32)
            cpu.mem_map(0x10000, 0x1000)
            cpu.mem_write(0x10000, bytes(payload[0x17e29:0x17e3a]))
            cpu.reg_write(UC_X86_REG_EAX, al)
            end = []
            def stop(uc, address, size, data):
                if address in [0x10004, 0x10011]:
                    end.append(address); uc.emu_stop()
            cpu.hook_add(UC_HOOK_CODE, stop)
            cpu.emu_start(0x10000, 0x10012, count=4)
            got = cpu.reg_read(UC_X86_REG_EIP)
            expected = 0x10004 if label == 'original' and al else 0x10011
            assert got == expected
            assert cpu.reg_read(UC_X86_REG_EAX) == al
            results.append({'loader': label, 'detector_al': al,
                            'path': 'reject' if got == 0x10004 else 'continue'})
    return results

def main():
    assert not DEST.exists(), 'Refusing to overwrite an existing ISO'
    assert digest(SOURCE) == SOURCE_SHA
    cd = pycdlib.PyCdlib(); cd.open(str(SOURCE))
    iso_rec = cd.get_record(iso_path='/I386/SETUPLDR.BIN')
    joliet_rec = cd.get_record(joliet_path='/I386/SETUPLDR.BIN')
    assert iso_rec.extent_location() == joliet_rec.extent_location()
    assert iso_rec.data_length == joliet_rec.data_length
    stream = io.BytesIO()
    cd.get_file_from_iso_fp(stream, iso_path='/I386/SETUPLDR.BIN')
    original = stream.getvalue()
    assert hashlib.sha256(original).hexdigest() == LOADER_SHA
    assert original[0x17e24:0x17e24 + len(CONTEXT)] == CONTEXT
    # Resolve message ID 0x236d through the actual message-table resource.
    resource = 0x23728
    blocks = struct.unpack_from('<I', original, resource)[0]
    text = None
    for k in range(blocks):
        low, high, offset = struct.unpack_from('<III', original, resource + 4 + k * 12)
        if not low <= 0x236d <= high: continue
        cur = resource + offset
        for mid in range(low, high + 1):
            size, flags = struct.unpack_from('<HH', original, cur)
            if mid == 0x236d: text = original[cur + 4:cur + size]
            cur += size
    assert text and b'Windows NT requires an 80486 or later processor.' in text
    patched = bytearray(original); patched[SITE] = 0xeb # JE +13 -> JMP +13
    assert [i for i, (a, b) in enumerate(zip(original, patched)) if a != b] == [SITE]
    tests = test_branch(original, patched)
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    before = [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
              for i in md.disasm(original[0x17e24:0x17e3a], 0x17e24)]
    after = [f'{i.address:#x}: {i.mnemonic} {i.op_str}'
             for i in md.disasm(patched[0x17e24:0x17e3a], 0x17e24)]
    extent = iso_rec.extent_location()
    absolute = extent * 2048 + SITE
    boot = cd.eltorito_boot_catalog.initial_entry
    boot_params = [boot.boot_indicator, boot.boot_media_type, boot.load_segment,
                   boot.system_type, boot.sector_count, boot.load_rba]
    cd.close()
    with SOURCE.open('rb') as a, DEST.open('xb') as b:
        while block := a.read(1 << 20): b.write(block)
    with DEST.open('r+b') as f:
        f.seek(absolute); assert f.read(1) == b'\x74'
        f.seek(absolute); f.write(b'\xeb')
    differences = []
    with SOURCE.open('rb') as a, DEST.open('rb') as b:
        offset = 0
        while old := a.read(1 << 20):
            new = b.read(len(old)); assert len(new) == len(old)
            if new != old:
                differences += [offset + i for i, (x, y) in enumerate(zip(old, new)) if x != y]
            offset += len(old)
        assert not b.read(1)
    assert differences == [absolute]
    cd = pycdlib.PyCdlib(); cd.open(str(DEST))
    for args in [{'iso_path': '/I386/SETUPLDR.BIN'}, {'joliet_path': '/I386/SETUPLDR.BIN'}]:
        stream = io.BytesIO(); cd.get_file_from_iso_fp(stream, **args)
        assert stream.getvalue() == bytes(patched)
    boot = cd.eltorito_boot_catalog.initial_entry
    assert boot_params == [boot.boot_indicator, boot.boot_media_type, boot.load_segment,
                           boot.system_type, boot.sector_count, boot.load_rba]
    cd.close()
    out = ROOT / 'installer-386'; out.mkdir(exist_ok=True)
    (out / 'setupldr.bin').write_bytes(patched)
    report = {'source': str(SOURCE), 'source_sha256': SOURCE_SHA,
              'output': str(DEST), 'output_sha256': digest(DEST),
              'loader_original_sha256': LOADER_SHA,
              'loader_patched_sha256': hashlib.sha256(patched).hexdigest(),
              'loader_file_offset': SITE, 'iso_absolute_offset': absolute,
              'original_byte': '74', 'replacement_byte': 'eb',
              'message_id': '0x236d', 'before': before, 'after': after,
              'branch_tests': tests, 'iso_bytes_changed': len(differences),
              'iso_and_joliet_aliases_verified': True, 'boot_unchanged': True,
              'scope': 'Only explicit installer CPU rejection bypassed. CPU detection, '
                       'kernel, HAL, drivers and user-mode instruction support unchanged.'}
    (ROOT / 'reports/installer-386-patch.json').write_text(json.dumps(report, indent=2))
    print(json.dumps({'output': str(DEST), 'iso_bytes_changed': 1, 'branch_cases': len(tests)}, indent=2))

if __name__ == '__main__': main()
