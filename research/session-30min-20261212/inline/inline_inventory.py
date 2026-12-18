"""Read-only top10 binding and conditional layout cost. Run python -B from audit root."""
from pathlib import Path
import sys,struct,json,hashlib,re
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from v59_common import pe, read, sha, REF, PARENT
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_GRP_JUMP, CS_GRP_CALL
from capstone.x86_const import X86_OP_IMM
MD=Cs(CS_ARCH_X86,CS_MODE_32)
MD.detail=True
RANKING=PARENT/'selection/inline-atomic-caller-priority-201535.json'
RANK=read(RANKING)
IMAGE=ROOT/'performance-v57/context-domain-profile386-r1/reports/run'
WIN='win32k.sys'
NT='ntoskrnl.exe'
BASE={r['module'].lower():r['base'] for r in read(IMAGE/'result.json')['loaded_kernel_modules']}
def output(name,value):
    new=(json.dumps(value,indent=2,ensure_ascii=False)+'\n').encode()
    path=HERE/name
    if path.exists(): assert new==path.read_bytes(),path
    else:path.write_bytes(new)

def code(raw,pc):
    ins=list(MD.disasm(raw,pc))
    assert bytes().join(bytes(x.bytes) for x in ins)==raw
    return ins

def relative(ins):
    assert (ins.group(CS_GRP_JUMP) or ins.group(CS_GRP_CALL)) and ins.operands[0].type==X86_OP_IMM
    return ins.operands[0].imm&0xffffffff

def jump(pc,target):
    data=b'\xe9'+struct.pack('<i',target-pc-5)
    assert relative(code(data,pc)[0])==target
    return data

def sources(module):
    path=REF/'sources'/module
    manifest=ROOT/'kernel-386-v15'/(module+'.static.json')
    binding=next(r for r in RANK['modules'] if Path(r['canonical_path']).name==module)
    assert sha(path)==binding['canonical_sha256'] and sha(manifest)==binding['historical_codegen_sha256']
    return path,pe(path.read_bytes()),read(manifest)

def snapshot():
    path=IMAGE/'guest-ram.bin'
    assert sha(path)==RANK['RAM_sha256']==read(IMAGE/'result.json')['ram_sha256']
    resident=Resident.__new__(Resident)
    resident.data=path.read_bytes()
    return resident

def source_start(im,a,module):
    if module!=WIN:return a
    before=im.get_data(a-11,11)
    if before.hex() in ['8b0125ff7fffff8bd04290','8b0125ff7fffff8bd04a90']:return a-9
    assert before.hex()=='25ff7fffff81cb00800000'
    assert im.get_data(a-17,6).hex()=='8b41048b5904'
    return a-11

def all_refs(im,regions):
    # Conservative byte hypotheses independent of linear sweeps, rel8/32.
    # rel16 branch cannot reach linked VAs above 64KiB. Record immediate aliases.
    index={};known={}
    for name,(a,z) in regions.items():
        for x in range(a,z):
            assert x not in index
            index[x]=name
        for i in code(im.get_data(a,z-a),a):
            for x in range(i.address,i.address+i.size):known[x]=i.address
    base=im.OPTIONAL_HEADER.ImageBase
    results={k:dict(branch_candidates=[],VA_words=[],RVA_words=[],fixup_fields=[],fixup_targets=[],export_entries=[],directory_entries=[],PE_entry=[]) for k in regions}
    def record(at,kind,val):
        if at in index:results[index[at]][kind].append(val)
    record(im.OPTIONAL_HEADER.AddressOfEntryPoint,'PE_entry',im.OPTIONAL_HEADER.AddressOfEntryPoint)
    for sym in im.DIRECTORY_ENTRY_EXPORT.symbols:
        record(sym.address,'export_entries',dict(address=sym.address,name=(sym.name or b'').decode()))
    for d in im.OPTIONAL_HEADER.DATA_DIRECTORY:
        for k,(a,z) in regions.items():
            if d.VirtualAddress<z and d.VirtualAddress+d.Size>a:results[k]['directory_entries'].append(d.name)
    for block in im.DIRECTORY_ENTRY_BASERELOC:
        for fix in block.entries:
            if not fix.type:continue
            assert fix.type==3,fix.type
            for q in range(fix.rva,fix.rva+4):
                if q in index:
                    record(q,'fixup_fields',fix.rva)
                    break
            word=im.get_dword_at_rva(fix.rva)
            if word is not None:record(word-base,'fixup_targets',[fix.rva,word-base])
    for sec in im.sections:
        a,raw=sec.VirtualAddress,sec.get_data()
        if sec.Characteristics&0x20000000:
            for hit in re.finditer(b'[\xe8\xe9\xeb\x70-\x7f\xe0-\xe3\x0f]',raw):
                p=hit.start()
                if p+1>=len(raw):continue
                op=raw[p];n=w=1
                if op==0x0f:
                    if raw[p+1] not in range(0x80,0x90):continue
                    n,w=2,4
                elif op in (0xe8,0xe9):w=4
                if p+n+w>len(raw):continue
                dst=(a+p+n+w+int.from_bytes(raw[p+n:p+n+w],'little',signed=True))&0xffffffff
                if dst in index:
                    tag='interior of bound instruction' if known.get(a+p,a+p)!=a+p else 'exact instruction of window' if a+p in known else 'outside window, unclassified'
                    record(dst,'branch_candidates',dict(pc=a+p,target=dst,bytes=raw[p:p+n+w].hex(),classification=tag))
        for p in range(len(raw)-3):
            word=struct.unpack_from('<I',raw,p)[0]
            if word-base in index:record(word-base,'VA_words',[a+p,word-base])
            if word in index:record(word,'RVA_words',[a+p,word])
    return results

def main():
    resident=snapshot()
    lookup=[(PARENT/'atomic-FLAG-merge/bounded-occurrences-and-frequency.json','rows'),(PARENT/'atomic-EA-fold/multi-module-schema-and-occurrences.json','rows'),(PARENT/'atomic-EA-fold/general-displacement-supplement.json','new_nonzero_displacement_rows')]
    comp=[r for f,k in lookup for r in read(f)[k]]
    rows=[];excluded=[];refs={}
    for mod in [NT,WIN]:
        path,im,manifest=sources(mod)
        assert im.OPTIONAL_HEADER.ImageBase==BASE[mod]
        regs={}
        for pos,r in enumerate(RANK['rows'][:10],1):
            if r['module']!=mod:continue
            site=r['original_instruction_RVA']
            if site is None:
                excluded.append(dict(rank=pos,entries=r['observed_helper_entries'],reason='Shared adapter, no individual attribution'))
                continue
            win=next(w for w in manifest['windows'] if site in w['items'])
            assert win['items']==[site]
            a,z=win['start'],win['end'];prefix=r['current_prefix_RVA']
            t=win['trampoline_rva'];n=win['trampoline_size'];b=source_start(im,a,mod)
            original=bytes.fromhex(win['original'])
            assert len(original)==z-a
            old=code(original,a)
            assert [x.bytes.hex() for x in old]==[x['bytes'] for x in win['instructions']]
            native=bytes.fromhex(r['native_binding']['bytes'])
            assert next(x for x in old if x.address==site).bytes==native
            disk=im.get_data(b,z-b);ram=resident.read(BASE[mod]+b,z-b)
            td=im.get_data(t,n);tr=resident.read(BASE[mod]+t,n)
            assert ram[:a-b]==disk[:a-b] and td[prefix-t:]==tr[prefix-t:]
            assert im.get_data(r['native_binding']['RVA'],len(native))==native
            ed=relative(code(disk[a-b:a-b+5],a)[0]);er=relative(code(ram[a-b:a-b+5],a)[0])
            assert t<=ed<=prefix and t<=er<=prefix
            chain=[]
            for ins in MD.disasm(tr[er-t:prefix-t],er):
                chain.append(ins)
                if ins.mnemonic=='jmp':break
            if chain:assert chain[-1].mnemonic=='jmp' and relative(chain[-1])==prefix
            assert [x.mnemonic for x in chain] in [[],['mov','jmp'],['nop','jmp']]
            assert bytes(tr[prefix-t:prefix-t+3])==bytes.fromhex('9cfa60')
            assert relative(code(td[-5:],t+n-5)[0])==z
            savings=[c for c in comp if c['module']==mod and t<=c['window_RVA']<t+n]
            assert len(savings)==2
            for c in savings:
                assert im.get_data(c['window_RVA'],c['bytes']).hex()==c['original']
            body=sum(c['bytes']-len(bytes.fromhex(c['compact_replacement'])) for c in savings)
            conditional=0
            for c in win['copied']:
                if c['original_bytes'].startswith('75'):
                    oldj=code(bytes.fromhex(c['original_bytes']),c['original_rva'])[0]
                    newj=code(bytes.fromhex(c['new_bytes']),c['new_rva'])[0]
                    assert relative(oldj)==relative(newj) and td[c['new_rva']-t:c['new_rva']-t+6]==newj.bytes
                    conditional=4
            # Same template, adjacent continuation requires block movement. Keep LOCK slots.
            source_gain=2 if mod==WIN else 0
            inline_model=n-body-5-conditional
            capacity=z-a+source_gain
            key=f'{site:X}'
            regs[key]=(b,z)
            if old[-1].mnemonic=='ret':
                assert td[-6]==0xc3
                regs[key+'-trailing-jmp']=(t+n-5,t+n)
            rows.append(dict(rank=pos,module=mod,site_RVA=site,helper_entries=r['observed_helper_entries'],source_span=[b,z],window_RVA=a,window_original=original.hex(),source_disk=disk.hex(),source_resident=ram.hex(),disk_target=ed,resident_target=er,resident_chain_before_prefix=[f'{x.mnemonic} {x.op_str}'.strip() for x in chain],selected_prefix_RVA=prefix,trampoline_RVA=t,trampoline_bytes=n,disk_RAM_trampoline_diffs=[t+i for i,(x,y) in enumerate(zip(td,tr)) if x!=y],trampoline_sha256_disk=hashlib.sha256(td).hexdigest(),trampoline_sha256_ram=hashlib.sha256(tr).hexdigest(),suffix_jump_after_ret=old[-1].mnemonic=='ret',retained_model=dict(EA_and_FLAGS_potential=body,remove_final_JMP_if_adjacent=5,restore_short_Jcc_if_possible=conditional,nominal_inline_bytes=inline_model,source_gain=source_gain,capacity_from_original_window_and_neighbor=capacity,additional_bytes_required=inline_model-capacity)))
        refs[mod]=all_refs(im,regs)
    rows.sort(key=lambda r:r['rank'])
    assert len(rows)==9 and len(excluded)==1
    assert all(r['retained_model']['additional_bytes_required']>0 for r in rows)
    total=sum(r['helper_entries'] for r in rows)
    data=dict(script_sha256=sha(Path(__file__)),ranking_sha256=sha(RANKING),catalogs={str(p.relative_to(ROOT)):sha(p) for p,k in lookup},reference_modules=RANK['modules'][:2],RAM_sha256=RANK['RAM_sha256'],cohort=RANK['cohort'],total_entries=201535,bound_entries=total,top10_entries=total+excluded[0]['entries'],rows=rows,excluded=excluded,reference_hypotheses=refs,limits=['Conditional compact clone of current template retaining dispatch/native slots, LOCK slots, PrepareWrite, operation, adjacent continuation. Not a minimum over different algorithms. No pooling.','Raw rel8/32 branches in executable sections, raw dword VA/RVA in sections, PE export, entry, fixup and directory checks. Does not cover arbitrary computed targets, code as data, instruction aliasing, cross-section decoding or debugger recovery.','Trailing JMP after RET has no return fallthrough. It is not certified reusable.'],certified_free_PE_bytes=0,trampolines_removed=0)
    output('top10.json',data)
    for r in rows:
        ref=refs[r['module']][f"{r['site_RVA']:X}"]
        print(hex(r['site_RVA']),r['retained_model']['additional_bytes_required'],{k:v for k,v in ref.items() if v})
    print('Bound',total,'Top10',data['top10_entries'])
if __name__=='__main__':main()
