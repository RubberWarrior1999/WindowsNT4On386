"""Follow concrete resident transfers from historical windows to operation joins in two separate snapshots."""
from inputs import *
from scan import opname
from collections import defaultdict
import re

MODULES=['ntoskrnl.exe','win32k.sys','ntfs.sys']
HIST={n:ROOT/f'kernel-386-v15/{n}.static.json' for n in MODULES}
DRIVER=ROOT/'performance-v57/context-domain-profile386-r1/reports/run/result.json'
B=0x80100000
PRIOR=ROOT/'performance-v55/stock-CPU-selection-binding.json'
OLDER=ROOT/'performance-v55/original-sources/ntoskrnl.exe'
SCAN=DEST/'scan.json'

def snapshot(path,expect):
    meta=read(path)
    assert meta['ram_sha256']==expect
    cap=Resident.__new__(Resident); cap.data=path.with_name('guest-ram.bin').read_bytes()
    assert digest(cap.data)==expect
    bases={m['module'].lower():m['base'] for m in meta['loaded_kernel_modules']}
    assert bases['ntoskrnl.exe']==B
    return cap,bases

def op_at(cap,base,rva):
    n=min(15,4096-((base+rva)&4095))
    try:i=next(md.disasm_lite(cap.read(base+rva,n),rva,1))
    except StopIteration:
        i=next(md.disasm_lite(cap.read(base+rva,15),rva,1))
    return i

def cpu(cap,nt):
    gate=cap.read(B+0xf2c00,51); detector=cap.read(B+0xf2b90,110)
    assert gate==nt.get_data(0xf2c00,51)
    assert detector==nt.get_data(0xf2b90,110)
    assert gate.hex()=='9c5351525664803d3801000003751ce8000000005b81eb142c0f0080bb40b40400017707e867ffffffeb0231c05e5a595b9dc3'
    pcr=0xffdff000
    family=cap.read(pcr+0x138,1)[0]; count=cap.read(B+0x4b440,1)[0]
    assert family==3 and count==1
    prcb=cap.val(pcr+0x20)
    assert cap.val(pcr+0x1c)==pcr and prcb+0x18==pcr+0x138
    assert detector[:26].hex()=='9c5e89f181f100002000519d9c59569d31f1f7c1000020007433'
    assert detector[0x4d:0x6b].hex()=='89f181f100000400519d9c59569d31f1f7c1000004007506b801000000c3'
    return dict(gate=gate.hex(),detector=detector.hex(),family=family,number_processors=count,
        PRCB=prcb,PCR=pcr,assumption='FS=KPCR in kernel and ID/AC not writable on the target 386. On this condition the exact detector skips both CPUID and returns EAX=1. Snapshot data alone do not measure feature tests.')
def original(cap,nt):
    s=read(PRIOR)
    assert sha(OLDER)==s['original_kernel_sha256']
    stock=pe(OLDER.read_bytes())
    hits=sorted(x['core_RVA'] for x in read(SCAN)['rows'] if x['module']==MODULES[0] and x['disk']['op']=='cmpxchg8b')
    entries=sorted(s['selections'],key=lambda x:x['entry'])
    assert len(entries)==len(hits)==4
    rows=[]
    for z,h in zip(entries,hits):
        at=z['entry'];target=z['selected_target']; old=nt.get_data(at,5);new=cap.read(B+at,5)
        assert at<h<at+32 and old==stock.get_data(at,5)==bytes.fromhex(z['installed_disk'])
        assert new==bytes.fromhex(z['post_init_resident']) and new[0]==0xe9 and at+5+int.from_bytes(new[1:],'little',signed=True)==target
        assert cap.read(B+h,3)==nt.get_data(h,3)==stock.get_data(h,3)
        rows.append(dict(entry=at,disk=old.hex(),resident=new.hex(),target=target,opcode_RVA=h))
    return rows

def trace(cap,name,base,d,item,operation,w,profile):
    """Only generated operation, end before copied successors. Explore both arms of data-dependent Jcc."""
    at=item['rva']; cpu_helper=d['helpers']['I386StaticCpuCompatible']
    prepare=d['helpers']['I386StaticPrepareWrite']
    join=operation['stub_rva']+operation['stub_size']; native=operation['native_rva']
    if name=='win32k.sys' and at==0x40e78:join=0x127e00 # pair fused with next BSWAP
    assert cap.read(base+native,item['size'])==bytes.fromhex(item['bytes'])
    row={'site':at,'op':item['op'],'native':native,'start':w['start'],'join':join,'guard':False,
         'profile_entries':profile['observed_helper_entries'] if profile else 0}
    todo=[w['start']]; seen={};joins=0;helper_ret=set(); guard=set();jmp=[]
    allowed={w['start'],w.get('short_island_rva')}
    sub_base=None
    try:
        while todo:
            a=todo.pop()
            if a==join: joins+=1; continue
            if a in seen:continue
            assert len(seen)<128 and (a in allowed or 0<=a-w['trampoline_rva']<w['trampoline_size']),(name,hex(at),hex(a),hex(join))
            _,n,m,o=op_at(cap,base,a)
            assert not opname(m,o),(name,hex(at),hex(a),m,o)
            raw=cap.read(base+a,n); seen[a]=raw
            if m=='call':
                if o.startswith('0x') and int(o,16)==a+n:
                    # Directly check CALL next; POP EBX; SUB EBX,self-RVA as base producer.
                    assert cap.read(base+a+n,7)==b'\x5b\x81\xeb'+struct.pack('<I',a+n)
                    sub_base=a+n
                else:
                    if name=='ntoskrnl.exe':
                        dest=int(o,0)
                    else:
                        assert sub_base and re.fullmatch(r'dword ptr \[ebx \+ 0x[0-9a-f]+\]',o)
                        dest=int(o.split('+ ')[1][:-1],0)
                        assert cap.val(base+dest)==B+({cpu_helper:0xf2c00,prepare:0xf2c40}[dest])
                    if dest==cpu_helper:
                        assert cap.read(base+a+n,3)==bytes.fromhex('85c074')
                        guard.add(a+n+2);row['guard']=True
                    else:
                        assert dest==prepare
                        helper_ret.add(a+n)
            if m.startswith('j'):
                dest=int(o,0)
                jmp.append([a,dest])
                if a in guard:
                    assert m=='je' and dest==native-2 and cap.read(base+dest,2)==b'\x61\x9d'
                else:
                    todo.append(dest)
                    if m=='jmp':continue
            assert not m.startswith(('ret','iret','loop','int'))
            todo.append(a+n)
    except ValueError as error:
        row.update(status='missing',reason=str(error),missing_RVA=a)
        return row
    assert joins>=1 and native not in seen
    assert len(helper_ret)==(1 if item['op'] in ['xadd','cmpxchg'] else 0)
    if profile:
        assert helper_ret=={profile['helper_return_RVA']}
        a=profile['current_prefix_RVA'];n=profile['current_prefix_bytes']
        assert a in seen and digest(cap.read(base+a,n))==profile['prefix_sha256']
    f=sorted(seen.items()); assert all(a+len(raw)<=b for (a,raw),(b,_) in zip(f,f[1:]))
    row.update(status='bounded fallback',instructions=len(seen),prefix_and_body_sha256=digest(b''.join(struct.pack('<I',u)+s for u,s in f)),
               jmp_edges=jmp,helper_return=sorted(helper_ret),predicate_pruned_at=sorted(guard))
    return row

def module_rows(cap,name,base,cohort):
    d=read(HIST[name]);windows={w['items'][0]:w for w in d['windows'] if w['items']}
    ops={k['rva']:k for k in d['operations']}; direct={k['rva']:k for k in d['direct_optimizations']}
    assert len(ops)+len(direct)==len(d['items'])
    rows=[]
    for item in d['items']:
        at=item['rva']
        if at in ops:
            row=trace(cap,name,base,d,item,ops[at],windows[at],cohort.get((name,at)))
        else:
            row=dict(site=at,op=item['op'])
            try:
                _,n,m,o=op_at(cap,base,at);assert m=='lock add',(name,hex(at),m,o)
                row.update(status='direct LOCK ADD',bytes=cap.read(base+at,n).hex(),asm=m+' '+o)
            except ValueError as err:row.update(status='missing',reason=str(err),missing_RVA=at)
        rows.append(row)
    return rows

def main():
    profile=read(PROFILE)
    cohort={(r['module'],r['original_instruction_RVA']):r for r in profile['rows'] if r['original_instruction_RVA'] is not None}
    assert len(cohort)==65 and sum(r['observed_helper_entries'] for r in cohort.values())==184957
    nt=pe((ROOT/'performance-v44/sources/ntoskrnl.exe').read_bytes())
    result=[]
    for label,path,expected in [('v58',META,FILE_HASH),('v57',DRIVER,profile['RAM_sha256'])]:
        cap,bases=snapshot(path,expected)
        item=dict(snapshot=label,ram_sha256=expected,cpu=cpu(cap,nt),original_nt4_cmpxchg8b=original(cap,nt),providers={})
        for name in MODULES:
            rows=module_rows(cap,name,bases[name],cohort)
            print(label,name,Counter((r['status'],r.get('guard')) for r in rows),
                  sum(r.get('profile_entries',0) for r in rows if r['status']=='bounded fallback'),flush=True)
            item['providers'][name]=dict(base=bases[name],rows=rows)
        result.append(item)
    output('paths.json',dict(hashes={str(p.relative_to(ROOT)):sha(p)for p in [*HIST.values(),META,DRIVER,PROFILE,PRIOR,SCAN,DEST/'paths.py']},
        scope='Distinct snapshots. Entries count only the v57 profile. v58 joins compare prefix and helper PC to v57, not a new frequency. Start at each recorded operation window; stop before copied suffix at the native join. Helper internals, exceptional control and alternate interior entry points are not covered by this bounded CFG check.',
        snapshots=result))
if __name__=='__main__':main()

