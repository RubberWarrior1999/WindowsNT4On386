"""Use the CD's El Torito boot image instead of loading NT4's loader directly."""
from pathlib import Path
import struct, hashlib, json
root = Path(__file__).resolve().parent
path = root / 'vm/original-386/boot-cd-classic.img'
disk = bytearray(path.read_bytes())
backup = path.with_name('boot-cd-before-eltorito.img')
if not backup.exists():
    backup.write_bytes(disk)
start = struct.unpack_from('<I', disk, 454)[0]
bpb = start * 512
assert struct.unpack_from('<H', disk, bpb + 11)[0] == 512
spc = disk[bpb + 13]
reserved = struct.unpack_from('<H', disk, bpb + 14)[0]
fats = disk[bpb + 16]
entries = struct.unpack_from('<H', disk, bpb + 17)[0]
spf = struct.unpack_from('<H', disk, bpb + 22)[0]
directory = (start + reserved + fats * spf) * 512
data_sector = start + reserved + fats * spf + (entries * 32 + 511) // 512
menu = b'''timeout 0
default 0
title Windows NT 4 - El Torito CD boot
cdrom --init
map --hook
root (cd0)
chainloader (cd0)
boot
'''
for i in range(entries):
    offset = directory + i * 32
    if disk[offset:offset + 11] == b'MENU    LST':
        cluster = struct.unpack_from('<H', disk, offset + 26)[0]
        old_size = struct.unpack_from('<I', disk, offset + 28)[0]
        assert len(menu) <= ((old_size + spc * 512 - 1) // (spc * 512)) * spc * 512
        payload = (data_sector + (cluster - 2) * spc) * 512
        disk[payload:payload + spc * 512] = menu.ljust(spc * 512, b'\0')
        struct.pack_into('<I', disk, offset + 28, len(menu))
        break
else:
    raise RuntimeError('MENU.LST missing')
path.write_bytes(disk)
(root / 'reports/eltorito-boot-fix.json').write_text(json.dumps({
    'disk': str(path), 'backup': str(backup), 'menu': menu.decode(),
    'sha256': hashlib.sha256(disk).hexdigest(),
    'source': 'https://www.ipxe.net/appnote/boot_local_drive_with_grub4dos',
    'iso_modified': False
}, indent=2))
print('Updated', path)
