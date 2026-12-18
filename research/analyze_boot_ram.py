"""Inventory NT images and loader code in a saved, read-only RAM capture."""
from pathlib import Path
import sys, re, struct, json, hashlib
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
folder=ROOT/'reports'/sys.argv[1];ram=(folder/'guest-ram.bin').read_bytes()
known={}
for path in (ROOT/'nt4alive-original').iterdir():
 if path.suffix.lower() not in ['.exe','.dll','.sys']:continue
 try:q=pefile.PE(str(path),fast_load=True)
 except pefile.PEFormatError:continue
 key=(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.CheckSum,q.OPTIONAL_HEADER.SizeOfImage)
 known[key]=path.name
headers=[]
for m in re.finditer(b'MZ',ram):
 pos=m.start()
 if pos+64>len(ram):continue
 e=struct.unpack_from('<I',ram,pos+60)[0]
 if e>4096 or ram[pos+e:pos+e+4]!=b'PE\0\0':continue
 try:q=pefile.PE(data=ram[pos:pos+8192],fast_load=True)
 except pefile.PEFormatError:continue
 key=(q.FILE_HEADER.TimeDateStamp,q.OPTIONAL_HEADER.CheckSum,q.OPTIONAL_HEADER.SizeOfImage)
 headers.append({'physical':hex(pos),'name':known.get(key),'imagebase':hex(q.OPTIONAL_HEADER.ImageBase),
                 'size':hex(q.OPTIONAL_HEADER.SizeOfImage),'checksum':hex(q.OPTIONAL_HEADER.CheckSum)})
ldr=(ROOT/'installer-386/setupldr.bin').read_bytes();markers={}
for name,off in [('cpu_check',0x17e24),('loader_main',0x17df0),('detector',0x1d8c0),('disk_io',0x8a30)]:
 pattern=ldr[off:off+24]
 markers[name]=[hex(m.start()) for m in re.finditer(re.escape(pattern),ram)]
report={'headers':headers,'loader_markers':markers,'ivt6':ram[24:28].hex(),'ivt13':ram[52:56].hex(),
        'ivt10':ram[64:68].hex(),'bda_video':ram[0x449:0x466].hex(),
        'vga_text_ram_backing':ram[0xb8000:0xb8000+4000:2].decode('cp437')}
(folder/'boot-analysis.json').write_text(json.dumps(report,indent=2))
print(json.dumps({k:v for k,v in report.items() if k!='vga_text_ram_backing'},indent=2))
