"""Compare executable initialized PE bytes and present RAM. Offline evidence, not an execution trace."""
from inputs import *
from bisect import bisect_right
import re
from collections import defaultdict
OP={'cmpxchg','xadd','cmpxchg8b','bswap','invd','wbinvd','invlpg','cpuid','rdtsc','rdmsr','wrmsr','rdpmc','syscall','sysret','sysenter','sysexit','ud2','rsm','fxsave','fxrstor','ldmxcsr','stmxcsr','clflush','mfence','lfence','sfence','movaps','movups','emms','movq','pxor','maskmovq','movntq'}
PREFIX={0x26,0x2e,0x36,0x3e,0x64,0x65,0x66,0x67,0xf0,0xf2,0xf3}
def opname(m,o):
    q=m.split()[-1]
    if q in OP or q.startswith('cmov'): return q
    if q=='mov' and 'cr4' in o: return 'mov-cr4'
    return None
def decoded(buf,a):
    try:
        v=next(md.disasm_lite(buf[a:a+15],a,1))
    except StopIteration:return None
    return v
def scanner(buf,ranges):
    found={}
    for a,b,s in ranges:
        u=a
        while (u:=buf.find(b'\x0f',u,b))!=-1:
            ins=decoded(buf,u)
            if ins:
                _,n,m,o=ins
                op=opname(m,o)
                if op and u+n<=b:
                    found[u]={'section':s,'op':op,'core_bytes':buf[u:u+n].hex(),'core_decode':(m+' '+o).strip()}
            u+=1
    return found

def boot_image(p,im,cap):
    base=p['loaded_base']
    assert cap.read(base,2)==b'MZ'
    buf=bytearray(p['ImageSize']); raw=bytearray(p['ImageSize']); spans=[];disks=list(sections(im))
    for lo,hi,s in disks:
        data=im.get_data(lo,hi-lo)
        assert len(data)==hi-lo
        buf[lo:hi]=data
        for a in range(lo&~4095,hi,4096):
            u,v=max(a,lo),min(a+4096,hi)
            try:r=cap.read(base+u,v-u)
            except ValueError:continue
            raw[u:v]=r
            if spans and spans[-1][1]==u and spans[-1][2]==s:spans[-1]=(spans[-1][0],v,s)
            else:spans.append((u,v,s))
    return bytes(buf),bytes(raw),disks,spans

def walk(buf,ranges,roots,hits):
    """Only direct edges, both Jcc arms and after-call. Don't claim all targets or paths executable."""
    low=[x[0] for x in ranges]; assert low==sorted(low)
    known=bytearray(len(buf)); q=list(roots); seen=Counter(); indirect=Counter()
    while q:
        pc=q.pop()
        while 0<=pc<len(buf) and not known[pc]:
            k=bisect_right(low,pc)-1
            if k<0:break
            end=ranges[k][1]
            if pc>=end:break
            finish=min(end,pc+4096)
            prev=pc
            for a,n,m,o in md.disasm_lite(buf[pc:finish],pc):
                if known[a]:break
                known[a]=n
                seen['instructions']+=1
                t=m.split()[-1]
                if t[0]=='j' or t=='call' or t.startswith('loop'):
                    try: target=int(o,0)&0xffffffff
                    except ValueError:
                        indirect[t]+=1
                    else:
                        q.append(target)
                    if t=='jmp':break
                if t.startswith(('ret','iret')) or t in ('ljmp','int3','ud2','int1'):break
                pc=a+n
                if pc+15>finish and finish!=end: break
            if pc==prev or pc+15<=finish or finish==end:break
    for u,item in hits.items():
        for a in range(max(0,u-14),u+1):
            if not known[a] or a+known[a]<=u:continue
            _,n,m,o=decoded(buf,a)
            entry={'rva':a,'bytes':buf[a:a+n].hex(),'asm':(m+' '+o).strip()}
            if opname(m,o)==item['op'] and all(v in PREFIX for v in buf[a:u]):
                item.setdefault('boundary',[]).append(entry)
            else:item.setdefault('inside',[]).append(entry)
    return dict(seen,indirect=dict(indirect))

def linear(buf,ranges,hits):
    md.skipdata=True
    count=0
    for u,v,_ in ranges:
        for a,n,m,o in md.disasm_lite(buf[u:v],u):
            if m=='.byte': continue
            count+=1
            op=opname(m,o)
            if op:
                core=buf.find(b'\x0f',a,a+n)
                if core in hits:
                    hits[core]['linear']={'rva':a,'bytes':buf[a:a+n].hex(),'asm':(m+' '+o).strip()}
    md.skipdata=False
    return count

def combine(name,disk,ram,ranges,present,roots):
    d=scanner(disk,ranges); r=scanner(ram,present)
    rvs=sorted(set(d)|set(r)); rows=[]
    details={}
    for label,buf,sp,hits in [('disk',disk,ranges,d),('resident',ram,present,r)]:
        details[label]=dict(section_bytes=sum(v-u for u,v,_ in sp),
            linear_instruction_count=linear(buf,sp,hits),candidate_core_bytes=len(hits),
            direct_cfg=walk(buf,sp,roots,hits))
    for a in rvs:
        n=max(len(bytes.fromhex(b[a]['core_bytes'])) for b in (r,d) if a in b)
        resident=any(lo<=a and a+n<=hi for lo,hi,_ in present)
        rows.append({'module':name,'core_RVA':a,'disk':d.get(a),'resident':r.get(a),
            'disk_raw':disk[a:a+n].hex(),'resident_raw':ram[a:a+n].hex() if resident else None,
            'binding':'absent/unresolved' if not resident else 'equal' if disk[a:a+n]==ram[a:a+n] else 'changed'})
    return rows,details

def main():
    cap=resident(); summaries=[];rows=[]
    for p,im in providers():
        name=p['module']; disk,ram,ranges,present=boot_image(p,im,cap)
        roots={im.OPTIONAL_HEADER.AddressOfEntryPoint}
        if hasattr(im,'DIRECTORY_ENTRY_EXPORT'):
            roots.update(s.address for s in im.DIRECTORY_ENTRY_EXPORT.symbols if not s.forwarder)
        result,stats=combine(name,disk,ram,ranges,present,roots)
        print(name,len(result),stats['disk']['direct_cfg'].get('instructions'),stats['resident']['direct_cfg'].get('instructions'),flush=True)
        summaries.append(dict(module=name,base=p['loaded_base'],sha256=p['sha256'],roots=len(roots),**stats))
        rows.extend(result)
    print('binding',Counter(x['binding'] for x in rows))
    for k in ['disk','resident']:
        print(k,Counter(x[k]['op'] for x in rows if x[k]),Counter(x[k]['op'] for x in rows if x[k] and x[k].get('boundary')))
    output('scan.json',dict(hashes={str(f.relative_to(ROOT)):sha(f) for f in [META,RAM,PROVIDERS,CP,DEST/'inputs.py',DEST/'scan.py']},
        modules=summaries,rows=rows,operations=sorted(OP)+['cmov*','mov cr4'],
        scan='All 0F offsets decoded in min(file bytes,virtual size) of executable sections. Hardware-present ranges only in snapshot. Core excludes preceding prefixes. Disk relocated to loaded base. No execution is inferred. CFG roots entry and exports, direct calls and both conditional branches; no indirect resolution.'))
if __name__=='__main__':main()

