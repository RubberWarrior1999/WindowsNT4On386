"""Byte ledger, initialization-time dispatch bypass and four VGA pair folds.

All edits are a 386-only overlay. v22 and all >=486 executable paths are kept.
Generic atomic bodies and their fault/copy-on-write PC mappings are unchanged.
VGA pairs retain the original second trampoline's memory instructions at their
exact existing RVAs, so pointer faults keep the same EIP, registers and EFLAGS.
"""
from imul_synthesis_v23 import *
from arithmetic_lite_v23 import decode_lite
SECOND=OUT/'second-pass'
META={
 'ntoskrnl.exe':ROOT/'kernel-386-v20/ntoskrnl.exe.static.json',
 'ntkrnlmp.exe':ROOT/'kernel-386-v20/ntkrnlmp.exe.static.json',
 'up-win32k.sys':ROOT/'kernel-386-v20/win32k.sys.static.json',
 'win32k.sys':ROOT/'reports/iso-v21/mp-modules/win32k.sys.static.json',
 'vga.dll':ROOT/'kernel-386-v20/vga.dll.static.json'}
PAIRS=[(0x8f21,0x8f26),(0x8f34,0x8f39),(0x8f71,0x8f76),(0x8f84,0x8f89)]


def records(key,p,rva,new,kind,description,new_relocations=()):
    rows=[];original=p.get_data(rva,len(new));cursor=0;force={n for a in new_relocations for n in range(a,a+4)}
    while cursor<len(new):
        if original[cursor]==new[cursor] and cursor not in force:cursor+=1;continue
        end=cursor+1
        while end<len(new) and (original[end]!=new[end] or end in force):end+=1
        while cursor<end:
            size=min(8,end-cursor,4096-((rva+cursor)&4095));at=rva+cursor
            for fix in new_relocations:
                if cursor<fix<cursor+size and fix+4>cursor+size:size=fix-cursor
            assert size>0 and all(not (fix<cursor<fix+4 or fix<cursor+size<fix+4) for fix in new_relocations)
            rows.append(dict(module=key,rva=at,end_rva=at+size,bytes=size,original=original[cursor:cursor+size].hex(),replacement=new[cursor:cursor+size].hex(),kind=kind,description=description,
                new_relocations=[fix-cursor for fix in new_relocations if cursor<=fix and fix+4<=cursor+size]))
            cursor+=size
    return rows


def compatible(p,operation):
    md=Cs(CS_ARCH_X86,CS_MODE_32);ins=list(md.disasm(p.get_data(operation['stub_rva'],operation['stub_size']),operation['stub_rva']))
    branch=next((n for n,i in enumerate(ins) if i.mnemonic in ['je','jz'] and i.op_str==hex(operation['native_rva']-2)),None)
    if branch is None:
        # Capstone may print a non-zero padded target; inspect branch operand.
        branch=next(n for n,i in enumerate(ins) if i.mnemonic in ['je','jz'])
    assert ins[branch+1].mnemonic=='popal' and ins[branch+2].mnemonic=='popfd'
    return ins[branch+3].address


def main():
    SECOND.mkdir(exist_ok=True);allrows=[];modules=[];pairs=[]
    for key,mpath in META.items():
        source=(OUT/'source'/key).read_bytes();p=pefile.PE(data=source);m=json.loads(mpath.read_text());overlay=bytearray(source);rows=[];valid=set();rejected=[]
        for w in m['windows']:
            at=w['start'];raw=p.get_data(at,5)
            if raw[:1]==b'\xe9' and at+5+int.from_bytes(raw[1:5],'little',signed=True)==w['trampoline_rva']:valid.update(w['items'])
            else:rejected.append(dict(start=hex(at),reason='Later revision retargeted this window or uses a short island; do not overwrite it.'))
        bodies={};operations={x['rva']:x for x in m['operations']};active=[]
        for op in m['operations']:
            if op['rva'] not in valid or op['operation'] not in ['bswap','xadd','cmpxchg']:continue
            at=op['stub_rva'];entry=compatible(p,op);bodies[op['rva']]=entry
            # This five-byte override is inert on disk and on all >=486 CPUs.
            rows+=records(key,p,at,core.relative(0xe9,at,entry),'HELPER_DISPATCH_BYPASS','Enter unchanged compatible body with original registers, flags and stack; skip the saved/restored CPU-selection prefix.')
            active.append(op)
        for w in m['windows']:
            if not w['items'] or w['items'][0] not in bodies:continue
            first=w['items'][0];at=w['start']
            # A look-back window may execute copied faulting loads BEFORE its
            # first operation. Keep that prelude and its exact fault PC.
            if operations[first]['stub_rva']!=w['trampoline_rva']:continue
            rows+=records(key,p,at,core.relative(0xe9,at,bodies[first]),'SOURCE_DISPATCH_BYPASS','Jump directly to the first compatible body; subsequent operations retain their own entry overrides.')
        saved_body_bytes=0;fault_anchors=[];shared_guard=None
        if key in ['up-win32k.sys','win32k.sys']:
            bm=json.loads((ROOT/'cas-folds-v22'/('win32k-up.json' if key.startswith('up-') else 'win32k-mp.json')).read_text())
            md=Cs(CS_ARCH_X86,CS_MODE_32);ins=list(md.disasm(p.get_data(bm['stub_rva'],bm['stub_size']),bm['stub_rva']))
            n=next(n for n,x in enumerate(ins) if x.mnemonic in ['je','jz']);guard=ins[n-2].address;end=ins[n].address+ins[n].size
            assert ins[n-2].mnemonic=='call' and ins[n-1].mnemonic=='test' and end-guard==14
            # Exact 14-byte constant-return + TEST sequence. No NOP, branch,
            # memory access, or extra per-call selector. XOR establishes zero,
            # LEA computes 1 with disp32, TEST uses its accumulator imm32 form.
            code=bytes.fromhex('31c08d84c001000000a9ffffffff');assert len(code)==14
            rows+=records(key,p,guard,code,'SHARED_BTS_CPU_GUARD','386 admission was selected at initialization; compute EAX=1 and the original TEST EAX,EAX flags in exactly 14 bytes.')
            shared_guard=dict(rva=guard,size=14,new_bytes=code.hex(),removed_cpu_guard_calls=1,call_sites=bm['call_sites'],full_word_guard_preserved=True)
        for op in [o for o in active if o['operation']=='bswap']:
            item=next(x for x in m['items'] if x['rva']==op['rva']);reg=item['dest_register'];assert reg!='esp'
            owner=next(w for w in m['windows'] if op['rva'] in w['items']);old_body=bodies[op['rva']]
            inline_prefix=owner['trampoline_rva']!=op['stub_rva'] or owner['items'][0]!=op['rva']
            start=op['stub_rva'] if inline_prefix else old_body
            if inline_prefix:
                rows=[r for r in rows if not (r['kind']=='HELPER_DISPATCH_BYPASS' and op['stub_rva']<=r['rva']<op['stub_rva']+5)]
                bodies[op['rva']]=start
            decoded=list(Cs(CS_ARCH_X86,CS_MODE_32).disasm(p.get_data(old_body,op['native_rva']-2-old_body),old_body))
            end=max(i.address for i in decoded if i.mnemonic=='jmp');capacity=end-start
            names={'eax':('al','ah'),'ebx':('bl','bh'),'ecx':('cl','ch'),'edx':('dl','dh')}
            if reg in names:
                low,high=names[reg];asm=f'pushfd; cli; xchg {low},{high}; ror {reg},16; xchg {low},{high}; popfd; jmp {op["stub_rva"]+op["stub_size"]};'
            else:asm=f'pushfd; cli; push eax; mov eax,{reg}; xchg al,ah; ror eax,16; xchg al,ah; mov {reg},eax; pop eax; popfd; jmp {op["stub_rva"]+op["stub_size"]};'
            code=core.assemble(asm,start);assert len(code)<=capacity
            rows+=records(key,p,start,code,'BSWAP_REGISTER_BODY','Preserve CLI/flags and copied preludes; remove PUSHAD/PIC/register spills in the 386-only body.')
            saved_body_bytes+=capacity-len(code)
        if key in ['vga.dll','up-win32k.sys','win32k.sys']:
            # The v14 source recovers native instruction boundaries currently
            # covered by v22 detours. Every byte in each recovered window is known.
            native_path=ROOT/'kernel-386-v14/source'/('vga.dll' if key=='vga.dll' else 'win32k.sys')
            if key=='win32k.sys':native_path=ROOT/'reports/iso-v21/mp-modules/source/win32k.sys'
            native=pefile.PE(str(native_path));_,_,protected,_=decode_lite(native.__data__[:])
            for first,second in PAIRS if key=='vga.dll' else [(0x40e78,0x40e7a)]:
                a,b=operations[first],operations[second];wa=next(w for w in m['windows'] if first in w['items']);wb=next(w for w in m['windows'] if second in w['items'])
                assert wa['end']==second and wa['items']==[first] and wb['items']==[second]
                assert not any(wa['start']<x<wb['end'] for x in protected)
                between=native.get_data(first+2,second-first-2);assert between in [b'',bytes.fromhex('0fa5c2')]
                start=bodies[first];tail=b['stub_rva']+b['stub_size']
                asm=f'''pushfd; cli; xchg al,ah; ror eax,16; xchg al,ah; popfd;
                {'.byte 15,165,194;' if between else ''}
                pushfd; cli; xchg dl,dh; ror edx,16; xchg dl,dh; popfd;
                jmp {tail};'''
                cap=(a['native_rva']-2)-start-2;code=core.assemble(asm,start);assert len(code)<=cap
                # Replace the individual first-body record set, never overlap.
                rows=[r for r in rows if not (r['kind']=='BSWAP_REGISTER_BODY' and start<=r['rva']<a['native_rva']-2)]
                rows+=records(key,p,start,code,'BSWAP_PAIR_MERGE','Two register swaps and SHLD share one compatible block; jump to unchanged memory tail of the second trampoline.')
                pairs.append(dict(module=key,first_rva=first,second_rva=second,start_rva=wa['start'],end_rva=wb['end'],body_rva=start,body_bytes=code.hex(),preserved_prelude_bytes=a['stub_rva']-wa['trampoline_rva'],
                                  fault_tail_rva=tail,body_size=len(code),capacity=cap,old_window_bytes=wb['end']-wa['start'],
                                  eliminated_operation_trampolines=1,eliminated_unconditional_jumps=3,memory_instruction_rvas_unchanged=True))
                fault_anchors.append(tail)
            # Shared-body free-space accounting: four second bodies are dormant
            # on 386, not overwritten/reused until reachability is separately proved.
        by_rva={}
        for r in rows:
            for n,b in enumerate(bytes.fromhex(r['replacement'])):
                at=r['rva']+n;assert at not in by_rva or by_rva[at]==b;by_rva[at]=b
            off=p.get_offset_from_rva(r['rva']);overlay[off:off+r['bytes']]=bytes.fromhex(r['replacement'])
        # Native bodies and relocation entries must be untouched by the overlay.
        for op in m['operations']:
            at=op['native_rva'];assert p.get_data(at,2)==bytes(overlay[p.get_offset_from_rva(at):p.get_offset_from_rva(at)+2])
        for block in p.DIRECTORY_ENTRY_BASERELOC:
            for fix in block.entries:
                if fix.type==3:assert not any(fix.rva<=r<fix.rva+4 for r in by_rva)
        (SECOND/(key+'.overlay')).write_bytes(overlay)
        modules.append(dict(module=key,metadata=str(mpath),active_operations=len(active),operations=[dict(rva=x['rva'],stub_rva=x['stub_rva'],body_rva=bodies[x['rva']],optimization=x.get('optimization')) for x in active],by_operation=dict(collections.Counter(x['operation'] for x in active)),shared_bts_guard=shared_guard,
                            removed_per_operation_cpu_selectors=len(active),patch_records=len(rows),patch_bytes=len(by_rva),
                            optimized_bswap_body_bytes_released=saved_body_bytes,rejected_windows=rejected,fault_anchors=fault_anchors,
                            invlpg_reintegrated=0,cmpxchg8b_reintegrated=0,secondary_priority_allocated_bytes=0))
        allrows+=rows;print(key,len(active),'compatible entry gates',len(rows),'overlay records',flush=True)
    report=dict(modules=modules,pairs=pairs,patch_records=allrows,
                strict_inline_at_original_sites=0,merged_bswap_pairs=len(pairs),eliminated_operation_trampolines=len(pairs),
                eliminated_unconditional_jumps=sum(x['eliminated_unconditional_jumps'] for x in pairs),
                original_arithmetic_size_neutral_bytes_released=0,
                limits='These are 386-only overlays requiring initialization-gate and semantic/fault tests. Helper bodies for XADD/CMPXCHG are unchanged. No memory instruction is moved in VGA pair merges. Released per-body space is not a contiguous function-wide allocation; no cross-module/lifetime reuse is claimed. No secondary-priority INVLPG/CMPXCHG8B reintegration has been allocated.')
    (SECOND/'overlay.json').write_text(json.dumps(report,indent=2)+'\n')


if __name__=='__main__':main()
