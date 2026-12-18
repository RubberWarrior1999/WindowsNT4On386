"""Read-only exact-installation export/inline inventory; no rewrite candidates."""
from v55_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86 import X86_OP_IMM,X86_OP_MEM
from static_386_plan import metadata_ranges
from collections import Counter
import re,traceback

PATTERN=re.compile(r'Interlocked|SpinLock|SList|PushEntry|PopEntry',re.I)
POST386={'xadd':'486','cmpxchg':'486','bswap':'486','invlpg':'486','invd':'486',
    'wbinvd':'486','cmpxchg8b':'CX8 feature','cpuid':'CPUID feature','rdtsc':'TSC feature',
    'rdmsr':'MSR feature','wrmsr':'MSR feature','rdpmc':'PCE feature',
    'sysenter':'SEP feature','sysexit':'SEP feature','ud2':'later-defined fault opcode'}

def cfg(p,start,limit=2048):
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    sections=[(s.VirtualAddress,s.VirtualAddress+len(s.get_data())) for s in p.sections if s.Characteristics&0x20000000]
    instructions={};todo=[start];unknown=[];calls=[]
    while todo and len(instructions)<limit:
        a=todo.pop()
        if a in instructions:continue
        if not any(x<=a<y for x,y in sections):unknown.append(dict(RVA=a,reason='outside executable raw section'));continue
        try:op=next(md.disasm(p.get_data(a,15),a,count=1))
        except Exception:unknown.append(dict(RVA=a,reason='undecoded'));continue
        record=dict(RVA=a,bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str,successors=[])
        instructions[a]=record
        if op.group(CS_GRP_RET):continue
        if op.group(CS_GRP_CALL):
            target=dict(RVA=a,asm=record['asm'])
            if op.operands[0].type==X86_OP_IMM:target['direct_target']=op.operands[0].imm
            else:target['indirect']=True
            calls.append(target)
        if op.group(CS_GRP_JUMP):
            if op.operands[0].type==X86_OP_IMM:
                record['successors'].append(op.operands[0].imm);todo.append(op.operands[0].imm)
            else:unknown.append(dict(RVA=a,reason='computed branch',asm=record['asm']))
            if op.mnemonic=='jmp':continue
        record['successors'].append(a+op.size);todo.append(a+op.size)
    if todo:unknown.append(dict(reason='instruction limit',remaining_entries=len(todo)))
    return dict(entry=start,instructions=[instructions[a] for a in sorted(instructions)],
        calls=calls,unknown_edges=unknown,normal_CFG_bounded=not unknown,
        calls_are_not_composed_contracts=True)

def main():
    assert not deadline_reached()
    descriptor=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
    os.write(descriptor,str(os.getpid()).encode());os.close(descriptor)
    try:
        fs=FAT16(WORK/'disk-cas-lab.img');modules=[];errors=[];exports=[];inline=[]
        try:
            names=sorted(n for n in fs.files if n.upper().startswith('/WINNT/SYSTEM32/') and n.lower().endswith(('.exe','.dll','.sys')))
            for n,path in enumerate(names):
                raw=fs.content(path)
                if raw[:2]!=b'MZ':continue
                digest=hashlib.sha256(raw).hexdigest()
                try:p=pe(raw)
                except Exception as e:errors.append(dict(path=path,sha256=digest,error=type(e).__name__));continue
                if p.FILE_HEADER.Machine!=0x14c:continue
                name=Path(path).name.lower();base=p.OPTIONAL_HEADER.ImageBase
                ex=[s for s in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]) if s.name and PATTERN.search(s.name.decode(errors='replace'))]
                metadata=metadata_ranges(p)
                md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
                counts=Counter();instructions_seen=0
                for section in p.sections:
                    if not section.Characteristics&0x20000000:continue
                    for op in md.disasm(section.get_data(),section.VirtualAddress):
                        if op.id==0:continue
                        if any(a<op.address+op.size and b>op.address for a,b,k in metadata):continue
                        instructions_seen+=1;mnemonic=op.mnemonic.removeprefix('lock ')
                        if mnemonic not in POST386:continue
                        counts[mnemonic]+=1
                        inline.append(dict(module=name,guest_path=path,image_sha256=digest,RVA=op.address,
                            bytes=op.bytes.hex(),asm=op.mnemonic+' '+op.op_str,
                            minimum_or_feature=POST386[mnemonic],LOCK_prefix=0xf0 in op.prefix,
                            memory_operand=any(o.type==X86_OP_MEM for o in op.operands),
                            status='STATIC_DECODE_CANDIDATE_NOT_DYNAMIC_EXECUTION',
                            metadata_overlap_excluded=True,computed_entry_coverage_not_complete=True))
                for symbol in ex:
                    label=symbol.name.decode(errors='replace')
                    item=dict(module=name,guest_path=path,image_sha256=digest,name=label,RVA=symbol.address,
                        forwarder=symbol.forwarder.decode() if symbol.forwarder else None)
                    if not symbol.forwarder:
                        flow=cfg(p,symbol.address)
                        emit('exports/'+digest+'-'+re.sub('[^A-Za-z0-9_.-]','_',label)+'.json',flow)
                        ops=[r['asm'].split()[0] if not r['asm'].startswith('lock ') else r['asm'].split()[1] for r in flow['instructions']]
                        item.update(CFG_path='exports/'+digest+'-'+re.sub('[^A-Za-z0-9_.-]','_',label)+'.json',
                            instruction_count=len(flow['instructions']),calls=len(flow['calls']),unknown_edges=flow['unknown_edges'],
                            post386=sorted(set(ops)&POST386.keys()),
                            native_386_instructions_only_in_local_CFG=not (set(ops)&POST386.keys()),
                            full_transitive_native_386_contract=False)
                    exports.append(item)
                modules.append(dict(module=name,guest_path=path,sha256=digest,bytes=len(raw),
                    PE_base=base,PE_timestamp=p.FILE_HEADER.TimeDateStamp,PE_checksum=p.OPTIONAL_HEADER.CheckSum,
                    image_size=p.OPTIONAL_HEADER.SizeOfImage,Interlocked_or_spin_exports=len(ex),
                    executable_linear_decoded_instructions=instructions_seen,post386_counts=dict(counts)))
                if n and n%30==0:print('Installed module audit',n,'/',len(names),'exports',len(exports),'static opcode candidates',len(inline),flush=True)
        finally:fs.close()
        emit('installed-Interlocked-exports.json',dict(scope='Exact closed private NT4 working disk; not vendor/other-OS binary assumptions',
            source_checkpoint='performance-v54/api-second-site386-r1-compact-checkpoint.json',
            modules=modules,exports=exports,errors=errors,
            counts=dict(modules=len(modules),exports=len(exports),static_opcode_candidates=len(inline)),
            uncovered=['Unloaded ISO modules are separate from this installation',
                'Computed entries, code-as-data and arbitrary inline instructions need independent reachability classification',
                'Local CFG does not compose callees, memory ownership, atomicity, exceptions or CPU assistance'],
            system_files_modified=False,new_candidate_admitted=False))
        emit('installed-post386-instructions.json',dict(sites=inline,
            aggregate=dict(Counter(r['asm'].removeprefix('lock ').split()[0] for r in inline)),
            linear_decode_is_not_execution_frequency=True,metadata_excluded=True,
            no_rewrite_candidates_created=True))
        print('Installed audit complete',len(modules),'modules',len(exports),'exports',len(inline),'static instructions',flush=True)
    finally:LOCK.unlink()

if __name__=='__main__':main()
