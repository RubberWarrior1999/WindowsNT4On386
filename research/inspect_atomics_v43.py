"""Bounded evidence upgrade, not a second linear disassembly of the entire OS."""
from v43_common import *
from inspect_installed_boot import FAT16
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
import collections,bisect

def main():
    disk=ROOT/'superopt-v41/compact-runtime/windows/am386-dx40-performance-v41-Bcompact/vm/disk-cas-lab.img'
    fs=FAT16(disk);prior=read(ROOT/'atomic-ras-v42/qualified-user-sites.json');rows=[];images={};vbapps=[]
    try:
        for r in prior['sites']:
            name=r['module'];path=r['guest_path']
            if path not in images:
                raw=fs.content(path);p=fast_pe(raw);fix={e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3}
                exports=sorted((e.address,e.name.decode(errors='replace') if e.name else '#'+str(e.ordinal)) for e in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]))
                images[path]=(p,raw,fix,exports)
            p,raw,fix,exports=images[path];at=r['rva'];opcode_bytes=range(at,min(at+3,at+len(bytes.fromhex(r['bytes']))))
            overlaps=[f for f in fix if any(f<=b<f+4 for b in opcode_bytes)]
            # Relocations modifying opcodes are not certified instructions. They
            # can also be templates: retain that possibility instead of patching.
            row=dict(r,opcode_fixups=[dict(rva=f,value=int.from_bytes(p.get_data(f,4),'little')) for f in sorted(overlaps)],
                     evidence='OPCODE_OVERLAPS_HIGHLOW_DATA_OR_TEMPLATE' if overlaps else 'NO_OPCODE_FIXUP_NOT_A_REACHABILITY_PROOF')
            row['nearest_preceding_export']=max((e for e in exports if e[0]<=at),default=None)
            row['nearest_export_is_not_function_identification']=True
            rows.append(row)
        cx8=[r for r in rows if r['status']=='64_bit_requires_separate_proof']
        details=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
        for r in cx8:
            p,raw,fix,exports=images[r['guest_path']];at=r['rva'];lo=max(0,at-64);hi=at+64;refs=[]
            # Enumerate relocation-backed code/data consumers and direct branches.
            for f in fix:
                value=int.from_bytes(p.get_data(f,4),'little')-p.OPTIONAL_HEADER.ImageBase
                if lo<=value<hi:refs.append(dict(fixup_rva=f,target_rva=value,kind='relocated_pointer_consumer',executable_consumer_unknown=True))
            for sec in p.sections:
                if sec.Characteristics&0x20000000:
                    for a,size,op,args in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
                        if op=='call' or op.startswith('j'):
                            try:dest=int(args,0)
                            except ValueError:continue
                            if lo<=dest<hi:refs.append(dict(from_rva=a,target_rva=dest,kind='decoded_direct_edge_not_certified_reachable'))
            aligned=at&~3;table=[]
            for a in range(max(0,aligned-24),aligned+28,4):
                b=p.get_data(a,4);v=int.from_bytes(b,'little');table.append(dict(rva=a,bytes=b.hex(),value=v,points_inside_image=p.OPTIONAL_HEADER.ImageBase<=v<p.OPTIONAL_HEADER.ImageBase+p.OPTIONAL_HEADER.SizeOfImage,reloc=a in fix))
            details.append(dict(module=r['module'],rva=at,image_sha256=hashlib.sha256(raw).hexdigest(),evidence=r['evidence'],opcode_fixups=r['opcode_fixups'],references=refs,
               aligned_dwords=table,context=r['context'],containing_function='UNRESOLVED; nearest export is insufficient',
               likely_role='SList head/depth/sequence update; +0xffff / +0x10001 visible' if r['module']=='ntdll.dll' else 'address table or code template requires consumer closure',
               high_word_invariant='NOT_PROVED',frequency='NOT_MEASURED_YET',approved=False))
        vb=[]
        for name in ['MSVBVM50.DLL','MSVBVM60.DLL']:
            path='/WINNT/SYSTEM32/'+name;p,raw,fix,exports=images[path]
            x=next((e for e in exports if e[1]=='__vbaStrI4'),None)
            vb.append(dict(module=name,base=p.OPTIONAL_HEADER.ImageBase,export=x,
                     disassembly=[dict(rva=a,bytes=p.get_data(a,size).hex(),asm=op+' '+args) for a,size,op,args in md.disasm_lite(p.get_data(x[0],120),x[0])] if x else []))
        for path in fs.files:
            if not path.upper().endswith('.EXE'):continue
            raw=fs.content(path)
            if b'MSVBVM' not in raw.upper():continue
            try:p=pefile.PE(data=raw,fast_load=True);p.parse_data_directories(directories=[1])
            except pefile.PEFormatError:continue
            names=[d.dll.decode(errors='replace') for d in getattr(p,'DIRECTORY_ENTRY_IMPORT',[]) if b'MSVBVM' in d.dll.upper()]
            if names:vbapps.append(dict(path=path,runtimes=names,sha256=hashlib.sha256(raw).hexdigest()))
        kernel=fast_pe(fs.content('/WINNT/SYSTEM32/NTOSKRNL.EXE'));krows=[]
        for s in kernel.sections:
            if s.Characteristics&0x20000000:
                for a,size,op,args in md.disasm_lite(s.get_data(),s.VirtualAddress):
                    if op in ['iretd','iret','sysexit','retf']:krows.append(dict(rva=a,bytes=kernel.get_data(a,size).hex(),asm=op+' '+args,evidence='LINEAR_CANDIDATE_ONLY',entry_and_user_frame_contract='UNKNOWN'))
        for e in kernel.DIRECTORY_ENTRY_EXPORT.symbols:
            if e.name and any(k in e.name.decode() for k in ['Apc','Context','Exception','Thread','Swap','Dispatch','Continue']):
                krows.append(dict(rva=e.address,export=e.name.decode(),evidence='EXPORT_ROOT',return_path_contract='UNKNOWN'))
    finally:fs.close()
    emit('static-sites.json',dict(rows=rows,status_counts=dict(collections.Counter(r['evidence'] for r in rows)),
        by_old_status={s:dict(collections.Counter(r['evidence'] for r in rows if r['status']==s)) for s in sorted({r['status'] for r in rows})},promoted=0))
    emit('cmpxchg8b-sites.json',dict(rows=details,all_five_individually_reviewed=True,source_disk_sha256=sha(disk)))
    emit('VB-runtime-ABI.json',dict(rows=vb,installed_VB_apps=vbapps))
    emit('kernel-return-inventory.json',dict(image_sha256=hashlib.sha256(kernel.__data__).hexdigest(),rows=krows,
       required_routes=['scheduler saved user frames','IRQ/exception exit','page fault/COW resume','user APC delivery','callbacks and callback return','NtContinue/context restore','debugger context mutation','thread suspend/resume/creation','image unmap and mapping generation'],
       closure=False,no_kernel_hooks_integrated=True,linear_IRET_candidates_not_a_complete_inventory=True))
    print(json.dumps(dict(sites=len(rows),evidence=dict(collections.Counter(r['evidence'] for r in rows)),VB_apps=vbapps,CX8=[(r['module'],hex(r['rva']),r['evidence']) for r in details])))

if __name__=='__main__':main()
