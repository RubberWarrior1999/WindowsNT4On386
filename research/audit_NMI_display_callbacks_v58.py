"""Resolve actual HAL display/reset providers from a closed NT4 capture."""
from v58_common import *
from inspect_installed_boot import FAT16
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_RET,CS_GRP_CALL,CS_GRP_JUMP
from capstone.x86_const import X86_OP_IMM,X86_OP_MEM

def main():
    folder=OUT/'kernel-prefix-TF-async386-r1/reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
    cap=Resident.__new__(Resident);cap.data=ram.read_bytes();val=lambda a:struct.unpack('<I',cap.read(a,4))[0]
    modules={r['module'].lower():r['base']for r in meta['loaded_kernel_modules']};hb=modules['hal.dll'];vb=modules['videoprt.sys'];sb=modules['s3.sys']
    disk=ROOT/'performance-v50/directdraw-s3-386-r1/vm/disk-cas-lab.img';fs=FAT16(disk)
    try:
        names={n:next(p for p in fs.files if p.upper().endswith('/'+n.upper()))for n in ['videoprt.sys','s3.sys']}
        files={n:fs.content(p)for n,p in names.items()}
    finally:fs.close()
    for n,b in files.items():put(OUT/'NMI-display-consumers'/('frozen-base-'+n),b)
    images={'hal.dll':pe((ROOT/'reports/installed-boot/disk.img-hal.dll').read_bytes()),**{n:pe(b)for n,b in files.items()}}
    for n,im in images.items():
        if im.OPTIONAL_HEADER.ImageBase!=modules[n]:im.relocate_image(modules[n])
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    def cfg(name,start,width):
        im=images[name];base=modules[name];todo=[start];seen={};calls=[];outside=[];mem=[]
        while todo:
            pc=todo.pop()
            if pc in seen:continue
            if not start<=pc<start+width:outside.append(pc);continue
            assert len(seen)<2000
            i=next(md.disasm(im.get_data(pc,15),base+pc,count=1));raw=bytes(i.bytes);actual=cap.read(base+pc,len(raw))
            seen[pc]=dict(RVA=pc,bytes=raw.hex(),asm=i.mnemonic+' '+i.op_str,relocated_disk_resident_equal=raw==actual)
            for o in i.operands:
                if o.type==X86_OP_MEM:mem.append(dict(RVA=pc,base=i.reg_name(o.mem.base),index=i.reg_name(o.mem.index),segment=i.reg_name(o.mem.segment),displacement=o.mem.disp,bytes=o.size,access=o.access))
            if i.group(CS_GRP_RET):continue
            if i.group(CS_GRP_CALL):calls.append(dict(RVA=pc,target=i.op_str));todo.append(pc+i.size);continue
            if i.group(CS_GRP_JUMP):
                if i.operands[0].type==X86_OP_IMM:todo.append(i.operands[0].imm-base)
                else:outside.append(dict(RVA=pc,indirect=i.op_str))
                if i.mnemonic!='jmp':todo.append(pc+i.size)
            else:todo.append(pc+i.size)
        return dict(module=name,base=base,entry_RVA=start,local_instructions=[seen[k]for k in sorted(seen)],calls_not_transitively_expanded=calls,outside=outside,memory_operands=mem,
            all_reachable_relocated_disk_resident_equal=all(r['relocated_disk_resident_equal']for r in seen.values()),explicit_FS_or_GS_reads=[r for r in mem if r['segment']in['fs','gs']])
    reset=val(hb+0x5d34);miniport=val(vb+0x1350);device=val(vb+0x1354)
    assert reset==vb+0xa44 and miniport==sb+0x64e
    specs=[('hal.dll',0x3ace,0xc0),('hal.dll',0x3a9c,0x32),('hal.dll',0x4394,6),('hal.dll',0x439a,6),('hal.dll',0x3762,0x300),('hal.dll',0x3cbe,0x150),('hal.dll',0x3c98,0x26),('hal.dll',0x3c40,0x58),('videoprt.sys',0xa44,0x22),('s3.sys',0x64e,0x44)]
    rows=[cfg(*args)for args in specs]
    assert all(r['all_reachable_relocated_disk_resident_equal']for r in rows)
    globals=[dict(module='hal.dll',RVA=rva,bytes=n,value=cap.read(hb+rva,n).hex())for rva,n in[(0x5c74,1),(0x5c78,1),(0x5d30,4),(0x5d34,4),(0x5d94,1)]]
    emit('NMI-display-consumers/actual-HAL-VideoPort-S3-reset-binding.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),RAM_sha256=sha(ram),frozen_base_disk_sha256=sha(disk),frozen_base_paths=names,
        sources={n:hashlib.sha256(b).hexdigest()for n,b in files.items()},globals=globals,records=rows,reset_callback=reset,miniport_reset=miniport,miniport_device=device,miniport_device_state34=cap.read(device+0x34,1).hex(),
        actual_pointer_chain='HAL[5D34] -> VideoPort+A44 -> VideoPort[1350] -> S3+64E, device argument VideoPort[1354]',
        direct_arguments='HAL passes80,50; VideoPort passes stored device plus those two values. No interrupted GPR or outgoingTSS pointer is an explicit argument in these local call adapters.',
        own_incoming_NMI_stack_not_reclassified_as_interrupted_helper_stack=True,
        limits=['Local CFGs and callback binding only; listed callees not automatically closed','No physical NMI injected','No hardware port/MMIO or terminal bugcheck/dump execution certified','Snapshot callback identity not universal future miniport configuration'],
        original_version_own_debug_temporaries_may_differ=True,no_arbitrary_TSS_or_stack_bytes_added_to_R=True,no_new_CPU_OS_SMT_or_accepted_campaign_replay=True,no_admission=True))
    print('NMI display/reset chain bound HAL -> VideoPort -> S3;',sum(len(r['local_instructions'])for r in rows),'local instructions, exact relocated disk/RAM; transitive limits explicit')

if __name__=='__main__':main()
