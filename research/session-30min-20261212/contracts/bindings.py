"""Bind selected WIN32K CMPXCHG paths to a sealed capture; no image output."""
from pathlib import Path
import sys,struct,json,hashlib
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
sys.dont_write_bytecode=True
sys.path.insert(0,str(ROOT))
from v58_common import REF,OUT,PARENT,pe,sha,read
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM

BASE=0xa0000000
KBASE=0x80100000
MD=Cs(CS_ARCH_X86,CS_MODE_32)
MD.detail=True
OLD=bytes.fromhex('81e1d50800008165202af7ffff094d20')
NEW=bytes.fromhex('334d2081e1d5080000314d20')
SPEC={0xc3494:(0,'edx',25025),0xc3470:(0,'edx',5217),
      0xc34f2:(4,'ebx',21439),0xc35db:(4,'ebx',13736),0xc369f:(4,'ebx',5307)}
def save(name,data):
    assert Path(name).name==name
    data=(json.dumps(data,ensure_ascii=False,indent=2)+'\n').encode()
    p=HERE/name
    if p.exists():
        assert p.read_bytes()==data, 'Divergent result: '+name
    else:p.write_bytes(data)
def decode(raw,pc):
    ops=list(MD.disasm(raw,pc))
    assert ops and sum(i.size for i in ops)==len(raw)
    return {i.address:i for i in ops}

def helper_if(raw):
    """Conservative forward may-IF; both outcomes for every Jcc, even improbable ones."""
    head=0xf2c40
    ops=decode(raw,head)
    assert ops[0xf2c4d].operands[0].imm==0xf2c52
    assert ops[0xf2e4e].mnemonic=='ret' and ops[0xf2e4e].operands[0].imm==16
    assert all(ops[a].mnemonic=='test' and ops[a].op_str=='dword ptr [esi + 0x20], 0x200' and
               ops[a+7].mnemonic=='je' and ops[a+7].operands[0].imm==0xf2e3c for a in [0xf2dbb,0xf2e1b])
    s={(head,0)};pending=[(head,0)];normal=set();raised=set()
    while pending:
        pc,b=pending.pop()
        i=ops[pc];m=i.mnemonic;n=pc+i.size
        out=[(n,b)]
        if m=='call':
            to=i.operands[0].imm
            if to==0x43b2c:
                # ExRaiseStatus, no normal continuation (INT3 follows).
                assert ops[n].mnemonic=='int3';raised.add(b);continue
            if to==0x2cb0a:
                assert ops[n].mnemonic=='cli'
                out=[(n,0),(n,1)] # assume no IF value on MM return
            else:assert to==n==0xf2c52
        elif m=='ret':normal.add((pc,b));continue
        elif m in {'sti','cli'}:out=[(n,int(m=='sti'))]
        elif m.startswith('j'):
            assert i.operands[0].type==X86_OP_IMM
            out=[(i.operands[0].imm,b)]+([] if m=='jmp' else [(n,b)])
        else:
            assert m in {'push','mov','sub','pop','cld','lea','xor','rep stosd','add','cmp','test','dec','inc','shr','and'}
        for t in out:
            if t not in s:s.add(t);pending.append(t)
    assert normal=={(0xf2e4e,0)} and raised=={0}
    assert {a for a,b in s if ops[a].mnemonic=='sti'}=={0xf2ddf,0xf2e33}
    return dict(entry_IF=0,reachable_PC_IF_pairs=len(s),normal_exit=[[hex(a),b] for a,b in sorted(normal)],
                STI=['0xf2ddf','0xf2e33'],CLI=['0xf2de5','0xf2e36'],if_at_ExRaiseStatus=sorted(raised),
                scope='CFG overapproximation. Both Jcc edges, either IF on normal MM return. No proof of delivery, map changes, fault recovery or no external interference.')
def bind():
    p=REF/'sources/win32k.sys';manifest=ROOT/'kernel-386-v15/win32k.sys.static.json'
    profile=OUT/'selection/inline-atomic-caller-priority-201535.json'
    folder=PARENT/'context-domain-profile386-r1/reports/run'
    facts=folder/'result.json';ram=folder/'guest-ram.bin'
    helper=ROOT/'performance-v56/context-LEA/resident-helper-original.bin'
    pins={p:'138e98368fb796e9a88aaa5d6ca6296396e4dcd885d1d1b855c4d94081eb8514',
          manifest:'a6dbe55264edf300b374003ae9a0f6cb21472358c8f78e8a400fa260b7b235ba',
          profile:'6e2fe72877c7b2f1e0336ecd0bc73906002711cda5ae257b3cffc7137116b5f5',
          ram:'cfb82a7cc234ba729ddeb6ddc2619ab4e0cb5aa7a33dff79c90f969dbbce4605',
          helper:'bc5ba67bc7d32836d74728caf491fce1bfaa328f564e579176d58d4b9e50a491'}
    assert all(sha(k)==h for k,h in pins.items())
    meta=read(facts);j=read(profile);m=read(manifest);im=pe(p.read_bytes())
    assert pins[ram]==meta['ram_sha256']==j['RAM_sha256']
    assert dict((r['module'].lower(),r['base'])for r in meta['loaded_kernel_modules'])['win32k.sys']==BASE
    c=Resident.__new__(Resident);c.data=ram.read_bytes()
    assert c.read(KBASE+0xf2c40,529)==helper.read_bytes()
    assert struct.unpack('<I',c.read(BASE+0x127c14,4))[0]==KBASE+0xf2c40
    previous_if=helper_if(helper.read_bytes())
    def exact(start,n):
        raw=im.get_data(start,n)
        assert len(raw)==n and raw==c.read(BASE+start,n),(hex(start),n)
        return raw
    # Preserve all LoadConfig lock targets, including intermediate NOPs.
    table=im.DIRECTORY_ENTRY_LOAD_CONFIG.struct.LockPrefixTable-BASE
    lock_list=list(struct.unpack('<7I',exact(table,28)))
    assert lock_list==[BASE+r['new_rva'] for r in m['lock_prefix_table']]+[0]
    assert all(exact(a-BASE,1)==b'\x90' for a in lock_list[:-1])
    sites=[]
    for row in j['rows']:
        if row['module']!='win32k.sys' or row['operation']!='cmpxchg':continue
        site=row['original_instruction_RVA'];disp,src,entries=SPEC[site]
        assert row['observed_helper_entries']==entries
        window=next(w for w in m['windows'] if w['items']==[site])
        stub=window['trampoline_rva'];size=window['trampoline_size']
        body=exact(stub,size)
        entry=window['start'];end=window['end']
        detour=exact(entry,end-entry);jump,=decode(detour,entry).values()
        prefix=row['current_prefix_RVA'];post=row['helper_return_RVA']
        assert jump.mnemonic=='jmp' and jump.operands[0].imm==(stub if disp else prefix)
        native=next(k for k in m['operations'] if k['rva']==site)['native_rva']
        opcode=next(i for i in window['instructions'] if i['rva']==site)
        assert exact(native,len(bytes.fromhex(opcode['bytes']))).hex()==opcode['bytes']
        # Bind through the first real conditional consumer. Either relocated
        # JNE followed by a common JMP or MOV EBX,EAX then JNE in the caller.
        extra=exact(end,4) if disp else b''
        pc_to_bytes={entry:detour,prefix:body[prefix-stub:]}
        if disp:
            nop,j2=decode(body[:6],stub).values()
            assert nop.mnemonic=='nop' and BASE+stub in lock_list
            assert j2.mnemonic=='jmp' and j2.operands[0].imm==prefix
            pc_to_bytes[stub]=body[:6]
        if extra:pc_to_bytes[end]=extra
        orig={pc:i for pc0,seq in pc_to_bytes.items() for pc,i in decode(seq,pc0).items()}
        assert orig[native].mnemonic=='cmpxchg'
        assert orig[native].op_str==('dword ptr [ecx + 4], ebx' if disp else 'dword ptr [ecx], edx')
        if disp:
            assert orig[end].mnemonic=='mov' and orig[end].op_str=='ebx, eax'
            assert orig[end+2].mnemonic=='jne'
            mismatch=orig[end+2].operands[0].imm;match=end+4
        else:
            branch=decode(bytes.fromhex(window['original']),site)[site+3]
            assert branch.mnemonic=='jne'
            mismatch=branch.operands[0].imm;match=end
        merge=stub+body.index(OLD)
        assert body.count(OLD)==1 and body[merge-stub+16:merge-stub+19]==bytes.fromhex('619deb')
        assert native==merge+22
        candidate=NEW+bytes.fromhex('619deb')+bytes([body[merge-stub+19]+4])
        assert len(candidate)==16
        after=dict(pc_to_bytes)
        off=merge-prefix
        after[prefix]=after[prefix][:off]+candidate+after[prefix][off+16:]
        alt={pc:i for pc0,seq in after.items() for pc,i in decode(seq,pc0).items()}
        assert orig[merge+18].operands[0].imm==alt[merge+14].operands[0].imm==native+orig[native].size
        assert not any(r.type and r.rva<merge+16 and merge<r.rva+4
                       for block in im.DIRECTORY_ENTRY_BASERELOC for r in block.entries)
        assert not any(merge<=ptr-BASE<merge+16 for ptr in lock_list)
        for v in [orig,alt]:
            for i in v.values():
                if i.mnemonic.startswith('j'):
                    assert i.operands[0].imm in set(v)|{match,mismatch}
        sites.append(dict(site=site,disp=disp,src=src,entries=entries,entry=entry,prefix=prefix,post=post,
             match=match,mismatch=mismatch,merge=merge,native=native,skipped=[merge+16,merge+20],
             full_stub_disk_RAM_sha256=hashlib.sha256(body).hexdigest(),full_stub_bytes=size,
             changed_window=[merge,merge+16],candidate=candidate.hex(),before=pc_to_bytes,after=after))
    assert sorted(s['site'] for s in sites)==sorted(SPEC)
    return sites,dict(files={str(k.relative_to(ROOT)):v for k,v in pins.items()},IF_flow=previous_if,
        canonical_disk_RAM_same=True,profile_entries=sum(k['entries'] for k in sites),
        combined_potential_bytes=4*len(sites),installed_changes=0,
        lock_table_RVA=table,lock_targets_RVA=[hex(p-BASE) for p in lock_list[:-1]],
        intermediate_NOP_JMP_entries=sum(k['entries'] for k in sites if k['disp']),sites=[
         {k:v for k,v in s.items() if k not in ('before','after')}for s in sites])
if __name__=='__main__':
    sites,data=bind()
    print(len(sites),data['profile_entries'],data['IF_flow'])
    save('bindings.json',data)
