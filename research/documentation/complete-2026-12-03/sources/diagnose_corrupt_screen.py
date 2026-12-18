"""Reproduce the Am386 corrupted-screen diagnosis from the saved VM RAM.
Read-only analysis; neither ISO nor guest disk is changed.
"""
from pathlib import Path
import struct,json,hashlib,sys,re
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
kernel=ROOT/'nt4alive-original/ntkrnlmp.exe'
k=kernel.read_bytes();p=pefile.PE(data=k,fast_load=True)
p.parse_data_directories([0])
assert hashlib.sha256(k).hexdigest()=='19ee83afadc5ad87ca41a390e55718520236a136af94f011a245bfbc3382c55d'
assert k[0xd1ae0:0xd1af7]==bytes.fromhex('807e18038902750f51515168860300006a5de8415bf4ff')
assert k[0x17712:0x17716]==bytes.fromhex('f00fc101')
assert k[0x451b0:0x451b7]==bytes.fromhex('66c74424020000')
exports={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
cs=Cs(CS_ARCH_X86,CS_MODE_32)
def disasm(rva,size):
 off=p.get_offset_from_rva(rva)
 return [f'{i.address:08X}: {i.bytes.hex()} {i.mnemonic} {i.op_str}' for i in cs.disasm(k[off:off+size],p.OPTIONAL_HEADER.ImageBase+rva)]
captures=[]
for label in ['am386-corrupt','am386-vga-corrupt']:
 folder=ROOT/'reports'/label;b=(folder/'guest-ram.bin').read_bytes()
 initial=struct.unpack_from('<6I',b,0x14ecd0)
 assert initial==(0x801d1af7,0x5d,0x386,0,0,0),initial
 nested=struct.unpack_from('<6I',b,0x14e8b0)
 assert nested==(0x8011ad8a,0x1e,0xc000001d,0x80117712,0,0),nested
 at=0x100000+exports['KiBugCheckData']
 latest=struct.unpack_from('<5I',b,at)
 assert latest[:3]==(0x1e,0xc000001d,0x80117712)
 matches=[m.start() for m in re.finditer(re.escape(struct.pack('<I',0x801451b0)),b[:0x200000])]
 captures.append({'label':label,'sha256':hashlib.sha256(b).hexdigest(),
  'original_bugcheck_stack_physical':'0x14ECD0','original_bugcheck_frame':[hex(x) for x in initial],
  'nested_bugcheck_stack_physical':'0x14E8B0','nested_bugcheck_frame':[hex(x) for x in nested],
  'KiBugCheckData_physical':hex(at),'KiBugCheckData':[hex(x) for x in latest],
  'page_fault_handler_eip_occurrences_below_2MiB':len(matches),
  'first_occurrence':hex(matches[0]),'last_occurrence':hex(matches[-1])})
report={'kernel_sha256':hashlib.sha256(k).hexdigest(),'cpu_gate':disasm(0xd1ae0,23),
 'unsupported_instruction':disasm(0x1770a,13),'captures':captures,
 'conclusion':'The kernel rejects CPU type 3 with STOP 0x5D / argument 0x386. KeBugCheckEx executes LOCK XADD [ECX], EAX at 0x80117712. This triggers STATUS_ILLEGAL_INSTRUCTION on Am386. Reentrant error handling, double-fault handling and page-fault frames corrupt kernel RAM.',
 'limits':['QEMU 486 comparison reaches kernel startup with direct CD and GRUB; it does not establish 386 compatibility or a completed installation.',
 'This diagnosis proves the Am386 chain. The prior RapidCAD failure has not been separately captured and may have a different initial cause.',
 'The installer ISO only skips SETUPLDR CPU rejection; its MP kernel is still unmodified. A kernel compatibility patch remains necessary.']}
(ROOT/'reports/corrupt-screen-diagnosis.json').write_text(json.dumps(report,indent=2))
print(json.dumps(report,indent=2))
