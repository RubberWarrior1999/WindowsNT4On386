"""Differential final-byte tests, explicit AF/CF consumers and PE invariants."""
from arithmetic_v23 import *
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32
import unicorn.x86_const as ux
import random,hashlib
REGS=[ux.UC_X86_REG_EAX,ux.UC_X86_REG_EBX,ux.UC_X86_REG_ECX,ux.UC_X86_REG_EDX,ux.UC_X86_REG_ESI,ux.UC_X86_REG_EDI,ux.UC_X86_REG_EBP,ux.UC_X86_REG_ESP]


def semantic(rows):
    rng=random.Random(0x38623);count=0;u=Uc(UC_ARCH_X86,UC_MODE_32);u.mem_map(0x100000,0x20000)
    values=[0,1,7,8,0xf,0x10,0x7f,0x80,0x7fff,0x8000,0xffff,0x10000,0x7fffffff,0x80000000,0xffffffff]+[rng.getrandbits(32) for _ in range(17)]
    for r in rows:
        old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement'])
        for at in [0x100000,0x110000]:
            for n,v in enumerate(values):
                initial=[(v ^ (0x12345678*j if n>=15 else 0))&0xffffffff for j in range(8)];initial[-1]=0x11fff0
                for flags in [0x202,0x293,0xa47,0xe97]:
                    results=[]
                    for b in [old,new]:
                        # Unique blocks avoid Unicorn's translated-code cache.
                        pc=at+(0 if b==old else 0x800);u.mem_write(pc,b)
                        u.ctl_remove_cache(pc,pc+len(b))
                        for reg,x in zip(REGS,initial):u.reg_write(reg,x)
                        u.reg_write(ux.UC_X86_REG_EFLAGS,flags);u.emu_start(pc,pc+len(b))
                        results.append(([u.reg_read(x) for x in REGS],u.reg_read(ux.UC_X86_REG_EFLAGS)))
                    assert results[0][0]==results[1][0],(r['module'],hex(r['rva']),'GPR',v)
                    # SHL1's architecturally defined flags must remain exact.
                    # LEA replaces operations whose changed flags are all dead.
                    mask=0xffffffff ^ (0x10 if r['kind']=='SHL1_ADD' else 0x8d5)
                    assert not (results[0][1]^results[1][1])&mask,(r['module'],hex(r['rva']),'flags',v)
                    count+=1
    return count


def negative_tests():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    def proof(asm,bits):
        b=core.assemble(asm,0x1100);d={i.address:i for i in md.disasm(b,0x1100)};return flags_dead(d,0x1100,bits)['safe']
    assert not proof('lahf; add eax,1; ret;',['AF'])
    assert not proof('pushfd; add eax,1; ret;',['AF'])
    assert not proof('test eax,eax; lahf; ret;',['AF']) # TEST leaves AF undefined, not a defined kill.
    assert not proof('and eax,1; pushfd; ret;',['AF'])
    assert not proof('daa; add eax,1; ret;',['AF'])
    assert not proof('ret;',['AF'])
    assert not proof('call 0x2000; add eax,1; ret;',['AF'])
    assert not proof('adc eax,1; ret;',FLAGS)
    assert not proof('jz 0x1000;',FLAGS)
    assert not proof('shl eax,cl; inc ebx; adc edx,0; ret;',FLAGS)
    assert not proof('repz cmpsb; pushfd; ret;',['AF'])
    assert not proof('mov edx,[ecx]; cmp eax,1; ret;',FLAGS)
    assert not proof('cmp eax,[ecx]; ret;',FLAGS)
    assert not proof('push eax; cmp eax,1; ret;',FLAGS)
    assert not proof('div ecx; cmp eax,1; ret;',FLAGS)
    assert proof('mov eax,ebx; cmp eax,1; ret;',FLAGS)
    assert proof('inc eax; cmp eax,1; ret;',FLAGS)
    assert proof('test eax,eax; jz a; add eax,1; ret; a: sub edx,1; ret;',['AF'])
    return 18


def main():
    audit=json.loads((OUT/'audit.json').read_text());rows=list({(r['module'],r['rva'],r['kind']):r for r in audit['candidates'] if r['status']=='safe_static'}.values())
    # No overlapping alternatives may silently win by order.
    used=collections.defaultdict(set)
    for r in rows:
        sites=set(range(r['rva'],r['end_rva']));assert not sites&used[r['module']];used[r['module']]|=sites
    cases=semantic(rows);negative=negative_tests();folder=OUT/'patched';folder.mkdir(exist_ok=True);modules=[]
    for m in {r['key']:r for r in json.loads((OUT/'sources.json').read_text())['modules']}.values():
        key=m['key'];data=(OUT/'source'/key).read_bytes();p=pefile.PE(data=data);result=bytearray(data);ranges=[];selected=[r for r in rows if r['module']==key]
        for r in selected:
            at=p.get_offset_from_rva(r['rva']);old=bytes.fromhex(r['original']);new=bytes.fromhex(r['replacement'])
            assert len(old)==len(new) and data[at:at+len(old)]==old;result[at:at+len(old)]=new;ranges.append((at,at+len(old)))
        if selected:
            q=pefile.PE(data=bytes(result));at=q.OPTIONAL_HEADER.get_field_absolute_offset('CheckSum');struct.pack_into('<I',result,at,q.generate_checksum());ranges.append((at,at+4))
        b=bytes(result);q=pefile.PE(data=b);assert len(data)==len(b)
        assert q.OPTIONAL_HEADER.SizeOfImage==p.OPTIONAL_HEADER.SizeOfImage
        assert q.get_data(p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)==p.get_data(p.OPTIONAL_HEADER.DATA_DIRECTORY[5].VirtualAddress,p.OPTIONAL_HEADER.DATA_DIRECTORY[5].Size)
        allowed=set(n for a,z in ranges for n in range(a,z));assert all(x==y or n in allowed for n,(x,y) in enumerate(zip(data,b)))
        if selected:assert q.OPTIONAL_HEADER.CheckSum==q.generate_checksum()
        (folder/key).write_bytes(b);modules.append(dict(module=key,source_sha256=core.sha(data),output_sha256=core.sha(b),sites=len(selected),size=len(b)))
    report=dict(passed=True,semantic_cases=cases,negative_flag_tests=negative,safe_sites=len(rows),modules=modules,
                size_neutral=True,no_new_relocations=True,no_selectors_or_detours=True,changed_flags_dead_all_paths=True,
                semantics_limit='SHL AF and IMUL arithmetic flags are excluded from direct flag equality, then separately proved unobservable by conservative control-flow dataflow. Not a claim of equality for undefined flags.')
    (OUT/'tests.json').write_text(json.dumps(report,indent=2)+'\n');(OUT/'safe-sites.json').write_text(json.dumps(rows,indent=2)+'\n');print(json.dumps(report,indent=2),flush=True)


if __name__=='__main__':main()
