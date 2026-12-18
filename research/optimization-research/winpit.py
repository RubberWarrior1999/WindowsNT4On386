"""Full selected WIN32K CMPXCHG paths through the first consumer and JNE."""
from astra import *
from bank import profiles,assemble,Ks,KS_ARCH_X86,KS_MODE_16,Cs,CS_ARCH_X86,CS_MODE_32
import random
def build():
    guard('prepare-WIN32K-PIT',100);budget(50000000)
    cpu='am386-dx40'
    dest=D/'winpit'/cpu;vm=dest/'template';assert not (dest/'plan.json').exists() and not (dest/'r1').exists()
    v=read(S/'branch-input.json')['db'];acc=read(S/'contracts/accumulator.json')['sites']
    image=REF/'sources/win32k.sys'
    assert sha(image)=='138e98368fb796e9a88aaa5d6ca6296396e4dcd885d1d1b855c4d94081eb8514'
    im=pe(image.read_bytes());base=0xa0000000
    options=[];chunks=[]
    for i,r in enumerate(v):
        pc=int(r['site'],16);a=pc-17;t=int(r['via'],16)
        raw=im.get_data(a-base,26);body=im.get_data(t-base,123)
        assert raw[:22].hex()==r['entry'] and raw[22:25]==bytes.fromhex('8bd875')
        assert body[:6]==bytes.fromhex('90e915000000') and body[27:32]==bytes.fromhex('9cfa6089e5')
        assert body[65:71].hex()=='ff93147c1200'
        var=next(s for s in acc if int(s['site'],16)==pc-base+1)
        assert bytes.fromhex(var['before'])==body[71:112]
        for err in (0,1):
            for mode in range(4):
                src=raw if mode&1==0 else raw[:17]+bytes.fromhex(r['redirect'])+raw[22:]
                op=body if mode&2==0 else body[:71]+bytes.fromhex(var['after'])+body[112:]
                assert pc+5+int.from_bytes(src[18:22],'little',signed=True)==t+(27 if mode&1 else 0)
                assert t+123+int.from_bytes(op[-4:],'little',signed=True)==pc+5
                # Trace both exits via distinct neutral MOV/RETs, after untouched JNE.
                write=lambda x:bytes.fromhex('c705b0000800')+struct.pack('<I',x)+b'\xc3'
                window=(src+write(0)).ljust(26+raw[25],b'\xcc')+write(1)
                assert len(window)<=144 and len(op)==123
                idx=len(options)
                options.append(dict(id=idx,case=i,site=hex(pc-base+1),mode=['stock','direct','eax11','both'][mode],mismatch=err,src=src.hex(),body=op.hex(),taken=hex(a+26+raw[25])))
                header=struct.pack('<4I',a,t,err,mode)
                chunks.append((0x12000+idx*320,header+window.ljust(144,b'\xcc')+op))
    assert chunks[-1][0]+len(chunks[-1][1])<0x14000
    seeds=[0,0xffffffff,0x7fffffff,0x80000000,0x7fff000f,0x5555aaaa,0x00008000,0x33330000]
    rows=[];rng=random.Random(12931)
    def add(k,n,g,rep,seed):
        err=options[k]['mismatch']
        rows.append(dict(id=len(rows),variant=k,n=n,group=g,rep=rep,seed=(seed&~32768)|(err<<15)))
    for j in range(4):
        for k in range(24):add(k,8,-1,j,seeds[j])
    for n in (128,512):
        for group in range(6):
            seq=list(range(24));rng.shuffle(seq)
            for rep,order in enumerate((seq,seq[::-1],seq[::-1],seq)):
                for k in order:add(k,n,group,rep,seeds[group])
    assert len(rows)==1248
    # Use prior ROM's paging skeleton. PDE640 maps the three selected WIN32K pages.
    tpl=(S/'gap5.py').read_text()
    setup=tpl.split("setup='''")[1].split("'''")[0]
    setup=setup.replace('mov eax,0x2000;mov cr3,eax;',"""mov dword ptr [0x830c],0x320003;mov dword ptr [0x84a0],0x321003;mov dword ptr [0x849c],0x322003;
    mov dword ptr [0x322c14],0x801f2c40;mov eax,0x2000;mov cr3,eax;""")
    main=tpl.split("main=f'''")[1].split("'''")[0].replace('{len(rows)}',str(len(rows)))
    main=main[:main.index('shl eax,10;')]+"""imul eax,eax,320;add eax,0x12000;mov esi,eax;
    mov edi,[esi];mov [0x800a8],edi;mov edx,[esi+4];mov eax,[esi+8];mov [0x800ac],eax;
    add esi,16;mov ecx,144;rep movsb;
    mov edi,edx;mov ecx,123;rep movsb;
    """+main[main.index('mov esi,[0x80040];mov ecx,[esi+12]'):]
    main=main.replace('mov eax,[0x400000];mov [edi+28]', 'mov eax,[0x400004];mov [edi+28]')
    main=main.replace('mov eax,[0xc0001000];mov [edi+44]', 'mov eax,[0x800b0];mov [edi+44]')
    main=main.replace('inc dword ptr [0x80004];','mov eax,[0x8005c];or eax,[0x80094];jnz fail;inc dword ptr [0x80004];').replace('done:hlt;jmp done;', 'done:hlt;jmp done;fail:mov dword ptr [0x80000],0x57f1bad0;jmp done;')
    main=main.replace('mov [0x400000],eax;add eax,1;', 'mov [0x400004],eax;mov dword ptr [0x800b0],2;and eax,0xffff7fff;cmp eax,[0x400004];')
    main=main.replace('call 0x801f731d;', 'call dword ptr [0x800a8];')
    main=main.replace('mov edx,ebx;xor edx,0x44556677;', 'mov edx,ebx;xor edx,[0x80084];')
    main=main.replace('add edx,1;xor edx,[0x400000];', 'or edx,0x8000;xor edx,[0x400004];or [0x8005c],edx;mov edx,[0x800ac];xor edx,[0x800b0];')
    raw=assemble(setup+main,0x10000);assert len(raw)<0x2000
    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes()
    assert hashlib.sha256(helper).hexdigest()==read(S/'layout.json')['steady_helper_sha256']
    reject=assemble('mov dword ptr [0x80000],0x57f1bad0;hlt;jmp $;',0x15000)
    payload=bytearray(0xe000)
    chunks.extend([(0x10000,raw),(0x15000,reject),(0x15400,helper),(0x18000,b''.join(struct.pack('<4I',r['id'],r['n'],r['variant'],r['seed'])for r in rows))])
    for at,data in chunks:
        assert at+len(data)<=0x1e000
        payload[at-0x10000:at-0x10000+len(data)]=data
    # Identical boot sequence and boundary detector to the inspected Am386 bank.
    import textwrap
    src=(D/'bank.py').read_text()
    block=src[src.index('    payload.extend('):src.index('    emit(str(dest.relative_to')]
    locals_copy={**globals(),**locals(),'handler':'; Unused in WIN32K fixture'}
    exec(compile(textwrap.dedent(block),'NT4 Am386 ROM wrapper','exec'),locals_copy)
    bios=locals_copy['bios']
    emit('winpit/'+cpu+'/plan.json',dict(cpu=cpu,profile=profiles[cpu],opts=options,rows=rows,expected_records=len(rows),bios=str(bios.relative_to(vm)),rom_sha=sha(bios),cfg_sha=sha(vm/'86box.cfg'),builder_sha=sha(Path(__file__)),boot_wrapper=sha(D/'bank.py'),payload_sha=sha(dest/'payload.bin'),targets=sha(dest/'boundaries.txt'),pcs=[locals_copy[k].address for k in ('begin','end')],time=utcnow(),frequency=1193182,
        gate='All output rows and both branch exits valid, correct CPL and clock. No PIT wrap; model discrepancy <=max(350cycles,3%). Six balanced groups at n128/512, each arm 4 times. Strong iff median>1, bootstrap lower>1, all 6 positive, p95 AA/BB < half median at both lengths (10000 resamples).',
        scope='Actual selected C34F2,C35DB,C369F through JNE; synthetic continuations. Real 529 byte PrepareWrite with private writable fixture. CPL0 IF0. No NT4 scheduler or real MM calls.'))
    print(len(options),len(rows),len(raw))
if __name__=='__main__':build()
