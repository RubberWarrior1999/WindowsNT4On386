"""Classify actual post-init bytes from a sealed RAM snapshot, without a VM."""
from v55_common import *
from analyze_static_runtime_v14 import Capture
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

class Resident(Capture):
    def physical(self,a,c=0x30000):
        pd=struct.unpack_from('<I',self.data,c+(a>>22)*4)[0]
        if not pd&1:raise ValueError('PDE absent')
        if pd&0x80:raise ValueError('Large PDE requires independent CPU qualification')
        pt=struct.unpack_from('<I',self.data,(pd&~4095)+((a>>12)&1023)*4)[0]
        if not pt&1:raise ValueError('PTE not hardware-present')
        at=(pt&~4095)+(a&4095)
        if at>=len(self.data):raise ValueError('PFN outside capture')
        return at

def main():
    folder=ROOT/'performance-v54/api-second-site386-r1/reports/run'
    meta=read(folder/'result.json');ram=folder/'guest-ram.bin'
    assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();base=int(meta['kernel_base'],16)
    assert cap.read(base,2)==b'MZ'
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;records=[];unknown=[]
    kernel=REF/'sources/ntoskrnl.exe';p=pe(kernel.read_bytes())
    for symbol in p.DIRECTORY_ENTRY_EXPORT.symbols:
        if not symbol.name or not any(x in symbol.name for x in [b'Interlocked',b'SpinLock']):continue
        try:
            data=cap.read(base+symbol.address,24);op=next(md.disasm(data,symbol.address,count=1))
            disk=p.get_data(symbol.address,24)
            record=dict(module='ntoskrnl.exe',name=symbol.name.decode(),RVA=symbol.address,
                observed_bytes=data.hex(),reference_disk_bytes=disk.hex(),same_first_24_bytes=data==disk,
                first_instruction=op.mnemonic+' '+op.op_str,
                post_initialization_snapshot_only=True,whole_loaded_image_identity_not_inferred=True)
            if op.mnemonic=='jmp' and op.operands and op.operands[0].type==2:
                target=op.operands[0].imm;record['runtime_direct_target']=target
                targetbytes=cap.read(base+target,48)
                record['runtime_target_instructions']=[dict(RVA=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)
                    for i in md.disasm(targetbytes,target)]
            records.append(record)
        except (ValueError,struct.error) as e:unknown.append(dict(name=symbol.name.decode(),reason=str(e)))
    users=[]
    for row in meta.get('all_process_modules',[]):
        if row['module'].lower()!='kernel32.dll':continue
        up=pe((REF/'sources/kernel32.dll').read_bytes());ubase=row['base'];cr3=row['CR3']
        for symbol in up.DIRECTORY_ENTRY_EXPORT.symbols:
            if not symbol.name or b'Interlocked' not in symbol.name:continue
            try:
                body=cap.read(ubase+symbol.address,16,cr3)
                users.append(dict(process=row['process'],CR3=cr3,loaded_base=ubase,name=symbol.name.decode(),
                    RVA=symbol.address,bytes=body.hex(),hardware_present_only=True,
                    image_size_matches=row['SizeOfImage']==up.OPTIONAL_HEADER.SizeOfImage))
            except (ValueError,struct.error) as e:unknown.append(dict(process=row['process'],name=symbol.name.decode(),reason=str(e)))
    emit('post-init-Interlocked-snapshot.json',dict(source_RAM=str(ram.relative_to(ROOT)),RAM_sha256=sha(ram),
        source_snapshot_was_existing_DDRAW_trial_not_new_OS_frequency_run=True,
        kernel_reference_sha256=sha(kernel),kernel_base=base,kernel_exports=records,user_exports=users,
        unknown=unknown,only_hardware_present_pages_read=True,
        zero_guest_writes_or_page_in_requests=True,static_opcode_presence_not_dynamic_execution=True))
    print('Post-init kernel routes',[(r['name'],hex(r['RVA']),r['first_instruction'],r['same_first_24_bytes']) for r in records if 'SList' in r['name'] or 'CompareExchange64' in r['name']],flush=True)

if __name__=='__main__':main()
