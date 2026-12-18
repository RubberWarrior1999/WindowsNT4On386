"""Static kernel/driver replacements, CPU-selected native/386 paths.

No kernel instruction uses the compatibility #UD handler. Original user-mode
emulation and CPU-specific native memory-manager wrapper remain from v13.
"""
from pathlib import Path
import sys,json,hashlib,struct
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_JUMP,CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from static_386_pe import Image
from static_386_helpers import CPU_EXPORT,MEM_EXPORT,cpu_asm,memory_asm
OUT=ROOT/'kernel-386-v14';CONTEXT={'edi':0,'esi':4,'ebp':8,'ebx':16,'edx':20,'ecx':24,'eax':28}
def sha(b):return hashlib.sha256(b).hexdigest()
def assemble(asm,rva):return bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=rva)[0])
def relative(op,at,target):return bytes([op])+struct.pack('<i',target-at-5)
def cpu_call(helper,kernel):
    if 'via_win32k' in helper:
        via=helper['via_win32k']
        return f'mov eax,[ebx+{via["anchor_iat_rva"]}]; sub eax,{via["anchor_export_rva"]}; call dword ptr [eax+{helper[CPU_EXPORT]}]'
    return f'call {helper[CPU_EXPORT]}' if kernel else f'call dword ptr [ebx+{helper[CPU_EXPORT]}]'
def memory_call(helper,kernel):
    if 'via_win32k' in helper:
        via=helper['via_win32k']
        return f'mov eax,[ebx+{via["anchor_iat_rva"]}]; sub eax,{via["anchor_export_rva"]}; call dword ptr [eax+{helper[MEM_EXPORT]}]'
    return f'call {helper[MEM_EXPORT]}' if kernel else f'call dword ptr [ebx+{helper[MEM_EXPORT]}]'
def load_saved(reg,to):return f'mov {to},[ebp+12]; add {to},4;' if reg=='esp' else f'mov {to},[ebp+{CONTEXT[reg]}];'

def operation(image,item,rva,helper,kernel):
    p=image.pe;original=bytes.fromhex(item['bytes']);at=item['rva']
    instructions=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(original,at));assert len(instructions)==1
    head=f'''pushfd; pushad; call cpu_pc; cpu_pc: pop ebx; sub ebx,cpu_pc;
    {cpu_call(helper,kernel)}; test eax,eax; jz native;
    popad; popfd;
    compatible: pushfd; cli; pushad; mov ebp,esp;
    call op_pc; op_pc: pop ebx; sub ebx,op_pc;'''
    body=[];op=item['op']
    if op=='bswap':
        off=CONTEXT[item['dest_register']]
        body.append(f'mov eax,[ebp+{off}]; xchg al,ah; rol eax,16; xchg al,ah; mov [ebp+{off}],eax;')
    elif op=='invlpg':body.append('mov eax,cr3; mov cr3,eax;')
    else:
        if 'dest_register' in item:body.append(f'lea edi,[ebp+{CONTEXT[item["dest_register"]]}];')
        else:
            mem=item['memory'];fixups=[x for x in image.original_relocs if at<=x<at+item['size']]
            disp=mem['displacement']&0xffffffff
            if fixups:
                assert len(fixups)==1 and int.from_bytes(p.get_data(fixups[0],4),'little')==disp
                body.append(f'mov edi,{(disp-image.base)&0xffffffff}; add edi,ebx;')
            else:body.append(f'mov edi,{disp};')
            if mem['base']:body += [load_saved(mem['base'],'eax'),'add edi,eax;']
            if mem['index']:body += [load_saved(mem['index'],'eax'),f'shl eax,{ {1:0,2:1,4:2,8:3}[mem["scale"]] }; add edi,eax;']
            body += [f'lea eax,[ebx+{at}]; push 4; push eax; push ebp; push edi; {memory_call(helper,kernel)};']
        src=CONTEXT[item['source_register']]
        if op=='xadd':body += [f'''mov eax,[edi]; mov edx,eax; add edx,[ebp+{src}]; pushfd; pop ecx;
            mov [ebp+{src}],eax; mov [edi],edx;''']
        else:body += [f'''mov eax,[ebp+28]; cmp eax,[edi]; pushfd; pop ecx; jne failed;
            mov edx,[ebp+{src}]; mov [edi],edx; jmp arithmetic;
            failed: mov eax,[edi]; mov [ebp+28],eax; arithmetic:''']
        body += ['and ecx,0x8d5; and dword ptr [ebp+32],0xfffff72a; or [ebp+32],ecx;']
    tail='popad; popfd; jmp done; native: popad; popfd;\n.byte '+','.join(str(b) for b in original)+'\ndone:'
    asm=head+'\n'+'\n'.join(body)+'\n'+tail
    code=assemble(asm,rva)
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    native=[i for i in md.disasm(code,rva) if i.mnemonic.removeprefix('lock ')==op]
    assert len(native)==1 and bytes(native[0].bytes)==original
    native_rva=native[0].address
    for old in image.original_relocs:
        if at<=old<at+len(original):image.relocs.add(native_rva+old-at)
    return code,{'rva':at,'operation':op,'stub_rva':rva,'native_rva':native_rva,'stub_size':len(code),'asm':asm}

def build(plan,kernel):
    name=plan['name'];data=(OUT/'source'/name).read_bytes();assert sha(data)==plan['sha256']
    image=Image(data);p=image.pe;new={};assembly=[];m=None
    if kernel:
        m=json.loads((ROOT/'kernel-386-v13'/(name+'.manifest.json')).read_text())
        assert sha(data)==m['output_sha256']
        exports={x.name.decode():x.address for x in p.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
        for export,asm in [(CPU_EXPORT,cpu_asm(m,exports)),(MEM_EXPORT,memory_asm(m,exports))]:
            rva=image.reserve(0,16);code=assemble(asm,rva);assert image.alloc(code,1)==rva
            new[export]=rva;assembly.append((export,rva,asm))
        image.exports(new);helper=new
        gate=image.reserve(0,16)
        asm=f'test byte ptr [ebp+0x6c],1; jz {m["config"]["fallback"]}; jmp {m["cpu_guard_ud_rva"]};'
        image.alloc(assemble(asm,gate),1)
        image.data[m['config']['hook']:m['config']['hook']+6]=relative(0xe9,m['config']['hook'],gate)+b'\x90'
    else:
        if name=='vga.dll':
            # NT4's graphics-image loader accepts its existing WIN32K imports,
            # not a newly added ntoskrnl dependency. Recover WIN32K's base from
            # an original imported Eng export, then call its already bound new
            # helper IAT slots. No VGA import descriptor or old slot changes.
            wm=json.loads((OUT/'win32k.sys.static.json').read_text())
            wp=pefile.PE(str(OUT/'source/win32k.sys'));we={x.name:x.address for x in wp.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
            anchor=next(x for d in p.DIRECTORY_ENTRY_IMPORT if d.dll.lower()==b'win32k.sys' for x in d.imports if x.name==b'EngAllocMem')
            helper={CPU_EXPORT:wm['helpers'][CPU_EXPORT],MEM_EXPORT:wm['helpers'][MEM_EXPORT],
                'via_win32k':{'anchor_iat_rva':anchor.address-image.base,'anchor_export_rva':we[anchor.name]}}
        else:helper=image.imports([CPU_EXPORT,MEM_EXPORT])
        gate=None
    direct=plan['direct_optimizations'];direct_rvas={x['rva'] for x in direct}
    for row in direct:
        at=row['rva'];old=bytes.fromhex(row['old_bytes']);newbytes=bytes.fromhex(row['new_bytes'])
        assert image.data[at:at+len(old)]==old
        image.data[at:at+len(old)]=newbytes
        for removed in row['removed_dead_instructions']:
            pos=removed['rva'];before=bytes.fromhex(removed['old_bytes']);after=bytes.fromhex(removed['new_bytes'])
            assert image.data[pos:pos+len(before)]==before;image.data[pos:pos+len(before)]=after
        for fix in list(image.relocs):
            if at<=fix<at+len(old):
                image.relocs.remove(fix);image.relocs.add(fix+row['relocation_shift'])
    items={x['rva']:x for x in plan['items'] if x['rva'] not in direct_rvas};windows=[];operations=[]
    # Remove every relocation in overwritten windows, restoring copied operands
    # only at their new locations. Never relocate an E9 displacement as data.
    for w in plan['windows']:
        for old in list(image.relocs):
            if w['start']<=old<w['end']:image.relocs.remove(old)
    for w in plan['windows']:
        start=image.reserve(0,16);code=bytearray();copied=[]
        for row in w['instructions']:
            old=row['rva'];now=start+len(code)
            if old in items:
                b,details=operation(image,items[old],now,helper,kernel);operations.append(details);code.extend(b)
            else:
                original=bytes.fromhex(row['bytes']);md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
                inst=next(md.disasm(original,old))
                if (inst.group(CS_GRP_JUMP) or inst.group(CS_GRP_CALL)) and inst.operands[0].type==X86_OP_IMM:
                    target=inst.operands[0].imm&0xffffffff
                    assert not w['start']<target<w['end']
                    b=assemble(inst.mnemonic+' '+hex(target),now)
                    assert not any(old<=x<old+len(original) for x in image.original_relocs)
                else:
                    b=original
                    for fix in image.original_relocs:
                        if old<=fix<old+len(original):image.relocs.add(now+fix-old)
                copied.append({'original_rva':old,'new_rva':now,'original_bytes':original.hex(),'new_bytes':b.hex()});code.extend(b)
        code.extend(relative(0xe9,start+len(code),w['end']))
        assert image.alloc(code,1)==start
        patch=(b'\xeb'+struct.pack('<b',w['short_island_rva']-w['start']-2)) if 'short_island_rva' in w else relative(0xe9,w['start'],start)
        assert len(patch)<=w['end']-w['start']
        image.data[w['start']:w['end']]=patch+bytes([0x90])*(w['end']-w['start']-len(patch))
        windows.append(dict(w,trampoline_rva=start,trampoline_size=len(code),copied=copied))
    lookup={w['start']:w for w in windows}
    for w in windows:
        if 'island_for' in w:
            at=w['island_rva'];target=lookup[w['island_for']]['trampoline_rva']
            image.data[at:at+5]=relative(0xe9,at,target)
    relocated_bytes={}
    for w in windows:
        for row in w['copied']:
            for off in range(len(bytes.fromhex(row['original_bytes']))):relocated_bytes[row['original_rva']+off]=row['new_rva']+off
    for item in operations:
        relocated_bytes[item['rva']]=item['native_rva']
    lock_prefixes=image.lock_prefixes(relocated_bytes)
    output=image.finish();q=pefile.PE(data=output)
    # Validate all old symbols/import slots and all generated HIGHLOW records.
    if kernel:
        ex={s.name.decode():s.address for s in q.DIRECTORY_ENTRY_EXPORT.symbols if s.name}
        assert all(ex[n]==v for n,v in exports.items()) and all(ex[n]==v for n,v in new.items())
        assert q.get_data(m['cow_pf_call_rva'],5)==p.get_data(m['cow_pf_call_rva'],5)
    else:
        oldslots={s.address:(d.dll.lower(),s.name,s.ordinal if s.import_by_ordinal else None) for d in p.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        newslots={s.address:(d.dll.lower(),s.name,s.ordinal if s.import_by_ordinal else None) for d in q.DIRECTORY_ENTRY_IMPORT for s in d.imports}
        assert all(newslots[a]==value for a,value in oldslots.items())
    got={e.rva for b in q.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type}
    assert got==image.relocs
    final={'name':name,'guest_path':plan['guest_path'],'source_sha256':sha(data),'output_sha256':sha(output),
           'base':image.base,'items':plan['items'],'windows':windows,'operations':operations,'direct_optimizations':direct,'helpers':helper,
           'kernel':kernel,'user_only_ud_gate_rva':gate,'old_relocations':len(image.original_relocs),
           'new_relocations':len(got),'source_size':len(data),'output_size':len(output),'lock_prefix_table':lock_prefixes,
           'scope':'One CPU; direct static trampolines. Native 486+ instructions; 386 software operations and native paging/COW preparation. Kernel #UD compatibility disabled; original v13 user-mode #UD retained.'}
    # Readers may hold a read-only PE mapping during invisible boot checks.
    # An identical rebuild need not truncate an already validated candidate.
    if not (OUT/name).exists() or (OUT/name).read_bytes()!=output:(OUT/name).write_bytes(output)
    (OUT/(name+'.static.json')).write_text(json.dumps(final,indent=2)+'\n')
    if kernel:
        manifest=dict(m);manifest.update(output_sha256=sha(output),previous_kernel_sha256=sha(data),
            relocation_rva=q.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,
            static_helpers=helper,static_ud_user_gate_rva=gate,kernel_mode_ud_compatibility_enabled=False,
            static_sites=len(plan['items']),direct_lock_add_sites=len(direct))
        (OUT/(name+'.manifest.json')).write_text(json.dumps(manifest,indent=2)+'\n')
    (OUT/(name+'.helpers.asm')).write_text('\n\n'.join(f'; {n} RVA {rva:X}\n{asm}' for n,rva,asm in assembly)+'\n')
    print(name,len(operations),'trampoline sites,',len(direct),'direct LOCK ADD,',len(windows),'windows,',len(output)-len(data),'added bytes',flush=True)
    return final

def main():
    plan=json.loads((OUT/'static-plan.json').read_text())
    assert plan['unplanned_sites']==0 and plan['rejected_forms']==0, 'Refuse partial static coverage'
    results=[]
    for module in sorted(plan['modules'],key=lambda x:(0 if x['name'] in ['ntoskrnl.exe','ntkrnlmp.exe'] else 2 if x['name']=='vga.dll' else 1,x['name'])):
        if not module['items']:continue
        results.append(build(module,module['name'] in ['ntoskrnl.exe','ntkrnlmp.exe']))
    report={'version':'v14','modules':[{'name':m['name'],'sites':len(m['operations'])+len(m['direct_optimizations']),
          'direct_lock_add':len(m['direct_optimizations']),'sha256':m['output_sha256']} for m in results],
        'total_static_sites':sum(len(m['operations'])+len(m['direct_optimizations']) for m in results),
        'direct_lock_add_sites':sum(len(m['direct_optimizations']) for m in results),'kernel_mode_ud_compatibility_enabled':False,
        'user_mode_ud_compatibility_retained':True,'installed':False}
    (OUT/'build-report.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
