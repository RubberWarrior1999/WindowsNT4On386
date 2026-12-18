"""XADD contextual synthesis pinned to installed NT4 DLLs; private fragments only."""
from edition import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_MEM_READ,UC_HOOK_MEM_WRITE,UC_MEM_READ
import unicorn.x86_const as U
import z3,random,itertools
from functools import reduce
from operator import xor
def zproof():
    x=z3.BitVec('old',32);c=z3.Bool('CF_in')
    def sign(v):return z3.Extract(31,31,v)==1
    cases=[]
    def check(tag,condition,expect='unsat'):
        z=z3.Solver();z.set(timeout=5000);z.add(condition)
        ans=str(z.check());res=dict(name=tag,status=ans,model=str(z.model()) if ans=='sat' else None)
        put(D/'smt-user'/(tag+'.smt2'),z.to_smt2().encode());cases.append(res);assert ans==expect,res
    check('domain',x==1,'sat')
    for diff in [-1,1]:
        v=x+diff
        szp=[sign(v),v==0,z3.Not(reduce(z3.Xor,[z3.Extract(k,k,v)==1 for k in range(8)]))]
        # CF survives INC/DEC, AF is the nibble carry or borrow of the final step.
        cf=z3.Extract(32,32,z3.ZeroExt(1,x)+z3.BitVecVal(diff&0xffffffff,33))==1
        af=(x&15)==(0 if diff<0 else 15)
        of=x==(0x80000000 if diff<0 else 0x7fffffff)
        ref=[cf,af,of,*szp]
        aluaf=((x^1^v)&16)!=0
        aluof=z3.And(sign(x) if diff<0 else z3.Not(sign(x)),sign(x)!=sign(v))
        altcf=z3.Not(z3.ULT(x,1)) if diff<0 else z3.ULT(v,x)
        alt=[altcf,aluaf,aluof,*szp]
        tag='minus' if diff<0 else 'plus'
        check(tag+'-six-flags',z3.Or(*[l!=r for l,r in zip(ref,alt)]))
        check(tag+'-incdec-CF-mismatch',cf!=c,'sat')
        check(tag+'-eax-preserved-invalid',v!=diff,'sat')
        check(tag+'-zero-branch', (v==0)!=(x==-diff))
        if diff<0:
            addaf=((x^0xffffffff^v)&16)!=0
            check('add_minus_one_AF_always_opposite',af==addaf)
            check('sub_without_cmc_CF',cf==z3.ULT(x,1))
            check('heap_AL_only_high_EAX_live',(v&0xffffff00)!=(diff&0xffffff00),'sat')
        else:check('heap_increment_AL_only_high_bits_live',(v&0xffffff00)!=0,'sat')
    return cases
def overlaps(im,at):
    data=im.get_memory_mapped_image();base=im.OPTIONAL_HEADER.ImageBase
    rel=[e.rva for b in getattr(im,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3]
    pointers=[k for k in rel if at<int.from_bytes(data[k:k+4],'little')-base<at+5]
    fields=[k for k in rel if k<at+5 and k+4>at]
    exports_inside=[n for n,x in exports(im).items() if at<x<at+5]
    slot=getattr(getattr(getattr(im,'DIRECTORY_ENTRY_LOAD_CONFIG',None),'struct',None),'LockPrefixTable',0)
    locks=[]
    if slot:
        for j in range(4096):
            ptr=int.from_bytes(im.get_data(slot-base+4*j,4),'little')
            if not ptr:break
            if at<=ptr-base<at+5:locks.append([slot-base+4*j,ptr-base])
    raw=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
    for lo,hi in sections(im):
        for i in re.finditer(rb'[\xe8\xe9\xeb\x70-\x7f\x0f]',data[lo:hi]):
            a=lo+i.start();b=data[a];n=5 if b in (232,233)else 6 if b==15 else 2
            if n==6 and not (0x80<=data[a+1]<=0x8f):continue
            d=a+n+int.from_bytes(data[a+n-(1 if n==2 else 4):a+n],'little',signed=True)
            if at<d<at+5:raw.append([a,d])
    return dict(overlap_HIGHLOW=fields,pointers_HIGHLOW=pointers,export_interiors=exports_inside,lock_entries=locks,raw_direct_interior_hypotheses=raw,indirect_closure=False)
def test(im,site,diff,code):
    # Compare at the first point where even EAX is killed. MOV/LEA kills it on
    # increment paths, the existing conditional split kills it separately on 2179.
    base=im.OPTIONAL_HEADER.ImageBase
    R=[getattr(U,'UC_X86_REG_'+s)for s in 'EAX ECX EDX EBX ESP EBP ESI EDI EFLAGS'.split()]
    target=0x50000800;stack=0x60001800
    machines=[]
    for body in [im.get_data(site,5),code]:
        u=Uc(UC_ARCH_X86,UC_MODE_32)
        u.mem_map(base,(im.OPTIONAL_HEADER.SizeOfImage+4095)&~4095)
        u.mem_write(base,bytes(im.get_memory_mapped_image()));u.mem_write(base+site,body)
        u.mem_map(target&~4095,8192);u.mem_map(stack&~4095,8192)
        machines.append(u)
    rnd=random.Random(20261213+site);summary=collections.Counter();delta=set()
    def p(n):return struct.pack('<I',n&0xffffffff)
    vals=[0,1,2,15,16,127,255,256,0x7fffffff,0x80000000,0x80000001,0xffffffff]+[rnd.getrandbits(32)for _ in range(116)]
    for idx,(x,interrupt) in enumerate(itertools.product(vals,(0,512))):
        initial=[diff&0xffffffff,target,0xc0000005,0x11223344,stack,stack+80,0x23456789,0x65432100,2|interrupt|(rnd.getrandbits(32)&0x8d5)]
        states=[];fronts=[]
        for u in machines:
            for reg,val in zip(R,initial):u.reg_write(reg,val)
            u.mem_write(stack-80,b'\x9b'*240);u.mem_write(target,p(x))
            if site==0x2179:u.mem_write(base+0x7978,bytes([idx&1]))
            events=[]
            def onmem(emu,k,a,w,value,opaque):
                if target<=a<target+4:events.append([int(k),a,w])
            h=u.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,onmem)
            u.emu_start(base+site,base+site+5,count=5);u.hook_del(h)
            assert u.reg_read(U.UC_X86_REG_EIP)==base+site+5
            assert bytes(u.mem_read(target,4))==p(x+diff) and len(events)==2 and events[0][0]==UC_MEM_READ
            fronts.append(([u.reg_read(reg) for reg in R],events))
            if site==0x2179:stop=0x21fe if x!=1 or idx&1 else 0x218f
            elif site==0x21c6:stop=0x21d7
            elif site==0x21da:stop=0x21e4
            elif site==0x2211:stop=0x2222
            else:stop=0x2940d
            u.emu_start(base+site+5,base+stop,count=16)
            assert u.reg_read(U.UC_X86_REG_EIP)==base+stop
            states.append(([u.reg_read(reg)for reg in R],bytes(u.mem_read(stack-80,240)),bytes(u.mem_read(target,4))))
        assert states[0]==states[1]
        assert fronts[0][0][1:]==fronts[1][0][1:] and fronts[0][1]==fronts[1][1]
        delta.add(fronts[0][0][0]!=fronts[1][0][0])
        summary[hex(stop)]+=1
    assert True in delta
    return dict(pairs=sum(summary.values()),stop=summary,intermediate_EAX_differs=True)
def main():
    guard('contexts',120)
    fs=disk();results=[];cases=zproof()
    try:
        for name,sites in [('CSRSRV',[0x2179,0x21c6,0x21da,0x2211]),('NTDLL',[0xcd56,0xcd80])]:
            path='/WINNT/SYSTEM32/'+name+'.DLL';raw=fs.content(path)
            assert digest(raw)==next(x['sha256']for x in read(D/'dll.json')['rows']if x['path']==path)
            im=pe(raw)
            for a in sites:
                diff=1 if a in [0x21c6,0x21da]else -1
                code=bytes.fromhex('f083410001' if diff>0 else 'f0832901f5')
                original=im.get_data(a,5)
                assert original==bytes.fromhex('f00fc101'+('40'if diff>0 else'48'))
                assert im.get_data(a-8,7)==b'\xb8'+struct.pack('<i',diff)+b'\x8b\x4d'
                if name=='NTDLL':assert im.get_data(0x29408,5).hex()=='558b442408'
                evidence=overlaps(im,a)
                print(name,hex(a),evidence,flush=True)
                results.append(dict(name=name,site=hex(a),image=digest(raw),delta=diff,old=original.hex(),candidate=code.hex(),references=evidence,**test(im,a,diff,code)))
    finally:fs.close()
    emit('contexts.json',dict(time=utcnow(),models=cases,results=results,program=sha(Path(__file__)),scope='386 valid encoding, private locked 32-bit ordinary RAM, writable mappings and live caller stack. EAX differs until first kill. Atomic RMW in model, not certification of bus/fault/exception behavior, MP scheduling or publication. No PE written.'))
    print('checked',sum(z['pairs']for z in results),'pairs',len(cases),'queries')
if __name__=='__main__':main()
