"""Resolve two interior Jcc hypotheses, XADD object provenance, and static LOCK tables."""
from contexts import *
def main():
    guard('operand and edge provenance',50)
    fs=disk();db=read(D/'dll.json');rs=read(D/'contexts.json')['results'];meta=read(META)
    ram=Resident.__new__(Resident);ram.data=META.with_name('guest-ram.bin').read_bytes()
    assert digest(ram.data)==db['ram']
    md=Cs(CS_ARCH_X86,CS_MODE_32)
    out=[];edges=[];obj=[];gates=[]
    try:
        for name in ['CSRSRV','KERNEL32','NTDLL']:
            path='/WINNT/SYSTEM32/'+name+'.DLL';raw=fs.content(path)
            row=next(r for r in db['rows']if r['path']==path);assert digest(raw)==row['sha256']
            im=pe(raw);data=im.get_memory_mapped_image();base=row['base']
            rel={e.rva for b in im.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type==3}
            lc=im.OPTIONAL_HEADER.DATA_DIRECTORY[10]
            table=getattr(getattr(getattr(im,'DIRECTORY_ENTRY_LOAD_CONFIG',None),'struct',None),'LockPrefixTable',0)
            u32=lambda x:int.from_bytes(data[x:x+4],'little')
            locked=[]
            if table:
                for i in range(4096):
                    v=u32(table-base+i*4)
                    if v==0:break
                    assert 0<=v-base<len(data)
                    locked.append([hex(v-base),data[v-base:v-base+6].hex()])
                else:raise AssertionError
            else:assert not lc.VirtualAddress
            out.append(dict(name=name,sha=digest(raw),directory=hex(lc.VirtualAddress),table=hex(table-base)if table else None,locks=locked))
            if name=='KERNEL32':
                for at in [0x5c0a0,0x5c110]:
                    code=[]
                    for i in md.disasm(data[at:at+64],at):
                        code.append([hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str])
                        if i.mnemonic=='ret':break
                    gates.append(code)
            if name!='CSRSRV':im.close();continue
            m=[q for q in meta['all_process_modules'] if q['module'].upper()=='CSRSRV.DLL' and q['SizeOfImage']==row['image_size']]
            assert len(m)==1
            proc=m[0];base2=proc['base']
            def get(at,n):return ram.read(base2+at,n,proc['CR3'])
            ins={i.address:i for i in md.disasm(data[0x2164:0x2235],0x2164)}
            found=[a for a in rel if u32(a)==base+0x2164]
            for c in rs:
                if c['name']!=name:continue
                at=int(c['site'],16);assert at in ins
                for fr,to in c['references']['raw_direct_interior_hypotheses']:
                    owner=next(i for i in ins.values() if i.address<=fr<i.address+i.size)
                    assert owner.mnemonic=='mov' and owner.size==7 and fr==owner.address+4 and fr-1 in rel and fr not in ins
                    assert get(fr-1,4)==struct.pack('<I',base2+u32(fr-1)-base)
                    edges.append(dict(raw=[hex(fr),hex(to)],canonical=hex(owner.address),operand=owner.op_str,reloc=hex(fr-1),resident=get(owner.address,7).hex(),resolution='interior of HIGHLOW immediate under procedure decode; alternate entries unproved'))
                a=at-15;assert ins[a].mnemonic=='mov' and a+3 in rel
                ptr=u32(a+3)-base;sec=im.get_section_by_rva(ptr)
                assert ptr%4==0 and ptr%4096<=4092 and sec.Characteristics&0x80000000
                assert get(a+3,4)==struct.pack('<I',base2+ptr)
                assert get(a+7,13)==data[a+7:at+5]
                assert ins[a+7].mnemonic=='mov' and ins[a+7].op_str.startswith('eax, ') and u32(a+8)==c['delta']&0xffffffff
                assert data[a+2]==data[at-1] and data[at-3:at-1]==bytes.fromhex('8b4d')
                obj.append(dict(site=hex(at),cell=hex(ptr),section=sec.Name.rstrip(b'\0').decode(),characteristics=hex(sec.Characteristics),stack_disp=data[at-1]-256,assembled=get(a,20).hex(),root_reloc=[hex(k)for k in sorted(found)],process=proc['process'],at_snapshot=get(ptr,4).hex()))
            im.close()
    finally:fs.close()
    assert len(edges)==2 and len(obj)==4
    emit('user-edges.json',dict(time=utcnow(),images=out,edges=edges,operands=obj,k32_first_block=gates,scope='Disk HIGHLOW and resident byte witness. Stack slot and destination disjoint assumed. No proof of PTE permissions, lifetime, alternate entries, or execution.'))
    print(edges,obj,gates,[(e['name'],e['locks'][:20])for e in out])
if __name__=='__main__':main()

