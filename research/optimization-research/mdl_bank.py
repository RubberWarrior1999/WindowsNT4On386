"""CPL0 component from allocation success to IRP test. No service calls or release."""
from astra import *
from bank import profiles,assemble,Ks,KS_ARCH_X86,KS_MODE_16,Cs,CS_ARCH_X86,CS_MODE_32
import random,textwrap
def build():
    guard('MDL isolated bank',80);budget(50000000)
    cpu='am386-dx40';dest=D/'mdlpit'/cpu;vm=dest/'template'
    assert not (dest/'plan.json').exists()
    data=read(D/'mdl-math.json');assert data['triples']==705
    opts=data['variants'];names=['original','mask24','sub20']
    seeds=[(0,0),(1,0),(4095,1),(4095,2),(0,8192),(12,512),(3000,131072),(1,65536)]
    inputs=[]
    for off,l in seeds:
        q0=(l-1)&0xffffffff
        q=((q0>>12)+(((q0&4095)+off)>>12))&65535
        inputs.append([0x480000+off,l,q*4+32,off])
    rng=random.Random(13157);rows=[]
    def add(k,n,g,rep,s):rows.append(dict(id=len(rows),n=n,group=g,rep=rep,variant=k,seed=s))
    for i in range(len(seeds)):
        for k in range(3):add(k,8,-1,i,i)
    for n in (64,256):
        for g in range(12):
            seq=list(range(3));rng.shuffle(seq)
            for rep,order in enumerate((seq,seq[::-1],seq[::-1],seq)):
                for k in order:add(k,n,g,rep,2+g%6)
    tpl=(S/'gap5.py').read_text()
    setup=tpl.split("setup='''")[1].split("'''")[0]
    setup=setup[:setup.index('mov esi,0x15000;')]+setup[setup.index('mov eax,0x2000;mov cr3,eax;'):]
    main=tpl.split("main=f'''")[1].split("'''")[0].replace('{len(rows)}',str(len(rows)))
    main=main[:main.index('shl eax,10;')]+"""shl eax,8;add eax,0x12000;mov esi,eax;
    mov edi,0x80111777;mov ecx,80;rep movsb;
    mov eax,[0x80084];shl eax,4;add eax,0x14000;mov esi,eax;mov edi,0x800a0;mov ecx,16;rep movsb;
    """+main[main.index('mov esi,[0x80040];mov ecx,[esi+12]'):]
    main=main[:main.index('mov eax,[0x80088];mov [edi+40]')]+"""movzx eax,word ptr [0x400004];mov [edi+40],eax;movzx eax,word ptr [0x400006];mov [edi+44],eax;
    mov eax,[0x400010];mov [edi+48],eax;mov eax,[0x400014];mov [edi+52],eax;mov eax,[0x400018];mov [edi+56],eax;mov eax,[0x80094];mov [edi+60],eax;
    mov eax,[0x8005c];or eax,[0x80094];jnz fail;
    """+main[main.index('inc dword ptr [0x80004];'):]
    main=main.replace('done:hlt;jmp done;', 'done:hlt;jmp done;fail:mov dword ptr [0x80000],0x57f1bad0;jmp done;')
    main=main[:main.index('mov eax,[0x80084];mov [0x400000]')]+"""mov esp,0x90000800;mov ebp,0x90000780;mov eax,[0x800ac];mov [ebp-8],eax;mov dword ptr [ebp-4],0x80000;
    mov edi,[0x800a0];mov ebx,[0x800a4];mov ecx,0x400000;
    mov dword ptr [ecx],0x41414141;mov dword ptr [ecx+4],0xa5a5a5a5;
    mov dword ptr [ecx+8],0x44332211;mov dword ptr [ecx+12],0x11223344;
    push 2;popfd;call 0x80111777;pushfd;pop dword ptr [0x80098];
    or [0x8005c],eax;xor ecx,0x400000;or [0x8005c],ecx;
    xor ebx,[0x800a4];or [0x8005c],ebx;xor edi,0x480000;or [0x8005c],edi;
    xor edx,8;or [0x8005c],edx;xor ebp,0x90000780;or [0x8005c],ebp;
    mov edx,esp;xor edx,0x90000800;or [0x8005c],edx;
    mov eax,esi;xor esi,[0x800a8];or [0x8005c],esi;
    mov edx,[0x400000];or [0x8005c],edx;mov edx,[0x400004];xor dx,ax;xor edx,0x80000;or [0x8005c],edx;
    mov edx,[0x400008];xor edx,0x44332211;or [0x8005c],edx;mov edx,[0x40000c];xor edx,0x11223344;or [0x8005c],edx;
    mov edx,[0x400010];xor edx,0x480000;or [0x8005c],edx;mov edx,[0x400014];xor edx,[0x800a4];or [0x8005c],edx;
    mov edx,[0x400018];xor edx,[0x800ac];or [0x8005c],edx;mov edx,[0x80098];and edx,0xffffffef;xor edx,2;or [0x8005c],edx;
    """+main[main.index('mov esp,[0x80060];'):]
    raw=assemble(setup+main,0x10000);assert len(raw)<0x2000
    payload=bytearray(0xe000)
    chunks=[(0x10000,raw),(0x14000,b''.join(struct.pack('<4I',*v) for v in inputs)),(0x18000,b''.join(struct.pack('<4I',r['id'],r['n'],r['variant'],r['seed'])for r in rows))]
    for i,x in enumerate(opts):
        b=bytes.fromhex(x['bytes'])+b'\xc3'
        assert len(b)<=80;chunks.append((0x12000+i*256,b.ljust(80,b'\xcc')))
    for at,data in chunks:payload[at-0x10000:at-0x10000+len(data)]=data
    src=(D/'bank.py').read_text()
    block=src[src.index('    payload.extend('):src.index('    emit(str(dest.relative_to')]
    scope={**globals(),**locals(),'handler':';none'}
    exec(compile(textwrap.dedent(block),'boot only','exec'),scope)
    bios=scope['bios']
    emit('mdlpit/'+cpu+'/plan.json',dict(cpu=cpu,profile=profiles[cpu],opts=opts,names=names,inputs=inputs,rows=rows,expected_records=len(rows),bios=str(bios.relative_to(vm)),rom_sha=sha(bios),cfg_sha=sha(vm/'86box.cfg'),builder_sha=sha(Path(__file__)),payload_sha=sha(dest/'payload.bin'),targets=sha(dest/'boundaries.txt'),pcs=[scope[k].address for k in ('begin','end')],time=utcnow(),frequency=1193182,gate='correct state and masked flags, warmed runs n64 and 256. 12 ABBA groups, 10000 bootstrap seed 1341, both med and lower >1, >=11/12 positive and control absolute p95 <half. No wrap; max(350cy,3%) model difference.',scope='11777 to 117BF exclusive then synthetic RET, owned header. Not provider cost, not variant integrated, zero length arithmetic control only.'))
    print(len(raw),len(rows))
if __name__=='__main__':build()
