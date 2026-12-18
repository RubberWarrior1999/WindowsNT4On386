from v51_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
source=ROOT/'inspect_scheduler_v51.py';text=source.read_text()
image=pe((REF/'sources/ntoskrnl.exe').read_bytes())
rva=next(e.address for e in image.DIRECTORY_ENTRY_EXPORT.symbols if e.name==b'KeGetCurrentThread')
decoded=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in Cs(CS_ARCH_X86,CS_MODE_32).disasm(image.get_data(rva,6),rva)]
emit('NT4-scheduler-r1-negative.json',dict(source_sha256=sha(source),reason='Expected FS-relative export; this NT4 UP export reads an absolute current-thread slot',actual_export=decoded,no_scheduler_offsets_or_durations_imported=True))
old="current=first.operands[1].mem;assert first.reg_name(current.segment)=='fs'and not current.base and not current.index\n    slot=current.disp"
new="current=first.operands[1].mem;assert not current.base and not current.index and not current.segment\n    slot=current.disp & 0xffffffff"
assert text.count(old)==1;text=text.replace(old,new)
old="dst.type==X86_OP_MEM and op.reg_name(dst.mem.segment)=='fs'and dst.mem.disp==slot and not dst.mem.base and not dst.mem.index"
new="dst.type==X86_OP_MEM and not dst.mem.segment and (dst.mem.disp & 0xffffffff)==slot and not dst.mem.base and not dst.mem.index"
assert text.count(old)==1;text=text.replace(old,new).replace('current_thread_FS_slot=slot','current_thread_absolute_slot=slot').replace("'NT4 FS current-thread slot'","'NT4 absolute current-thread slot'")
put(ROOT/'inspect_scheduler_v51_r2.py',text.encode())
print(decoded,flush=True)
