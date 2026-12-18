from differential import *
from unicorn import UC_PROT_READ,UC_PROT_ALL,UC_PROT_NONE,UcError,UC_ERR_WRITE_PROT,UC_ERR_READ_PROT
def main():
    guard('suffix fault model',45)
    ops={a['name']:a for a in read(D/'pit/am386-dx40/plan.json')['opts']}
    base=bytes.fromhex(ops['NT_active']['trampoline']);alt=bytes.fromhex(ops['NT_gap5']['trampoline'])
    src=bytes.fromhex(ops['NT_active']['source']);tail=base[:72]+alt[72:]
    assert tail[106:]==base[106:] and len(tail)==116
    put(D/'suffix-only.bin',tail)
    mats=[Machine(pc,stub,src,b,False)for b in [base,alt,tail]]
    rng=random.Random(553);pairs=0;delta=collections.Counter();faults=[]
    for k in range(128):
        rand=lambda:rng.getrandbits(32)
        w=rand();init=[rand(),rand(),rand(),rand(),sp,rand(),rand(),rand(),2|(rand()&(F|1536))]
        a,b,c=[m.trial(init,w) for m in mats]
        assert a[0]==c[0] and a[1]==b[1]==c[1]
        assert a[0][1]==b[0][1] and a[0][0][:8]==b[0][0][:8]
        delta[hex(a[0][0][8]^b[0][0][8])]+=1
        pairs+=1
        if k>=16:continue
        for prot,err in [(UC_PROT_NONE,UC_ERR_READ_PROT),(UC_PROT_READ,UC_ERR_WRITE_PROT)]:
            cut=[]
            for m in mats:
                z=m.z;z.mem_protect(dst&~4095,4096,prot)
                try:m.trial(init,w)
                except UcError as ex:assert ex.errno==err,ex
                else:raise AssertionError
                ip=z.reg_read(R[-1]);assert z.mem_read(dst,4)==p(w)
                cut.append(dict(ip=hex(ip),flags=hex(z.reg_read(R[-2])),regs=[hex(z.reg_read(i))for i in R[:8]]))
                z.mem_protect(dst&~4095,4096,UC_PROT_ALL)
                z.emu_start(ip,m.out,count=30)
                assert [z.reg_read(i)for i in R]==a[1][0] and z.mem_read(dst,4)==p(w+init[0])
            faults.append(dict(k=k,fault=err,states=cut))
    emit('suffix.json',dict(time=utcnow(),trios=pairs,entry_flags_xor_gap5=delta,bytes_changed=sum(i!=j for i,j in zip(base,tail)),faults=faults,order=['active','gap5','suffix_only'],scope='Unicorn protection trap after abstract successful call. Resume at failed instruction after restoring access. No NT4 handler or hardware fault claim. No cycles assigned.'))
    print(pairs,delta,len(faults))
if __name__=='__main__':main()

