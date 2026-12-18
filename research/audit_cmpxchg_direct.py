"""Read-only CMPXCHG loop classification and resident-RAM prototype checks.

No PE, VM, ISO or active patch is changed. Prototypes exclude the existing
CPU-selection and paging/COW wrappers; they are not installable replacements.
"""
from pathlib import Path
import sys,json,csv,struct,random,collections,bisect,hashlib
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from keystone import Ks,KS_ARCH_X86,KS_MODE_32
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
OUT=ROOT/'reports/cmpxchg-direct-study'
BASE=0x60000000;DATA=0x71000000;STACK=0x72008000
REGS={'eax':UC_X86_REG_EAX,'ebx':UC_X86_REG_EBX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,
      'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI,'ebp':UC_X86_REG_EBP,'esp':UC_X86_REG_ESP}
EDGES=[0,1,0x7fff,0x8000,0x7fffffff,0x80000000,0xfffffffe,0xffffffff]
def category(name,at,target):
    if target==at:return 'unconditional_exchange_loop'
    if name=='afd.sys' and at==0x2e9:return 'increment_if_nonzero'
    if name=='win32k.sys' and at in [0xc3470,0xc3494]:return 'conditional_masked_reference_count'
    if name=='ntkrnlmp.exe' and at==0x1bf81:return 'zero_tested_spinlock'
    if (name,at) in [('ntoskrnl.exe',0x352cd),('ntkrnlmp.exe',0x37ec5)]:return 'modulo_10_index_update'
    return 'conditional_compare_exchange'
def assemble(asm):return bytes(Ks(KS_ARCH_X86,KS_MODE_32).asm(asm,addr=BASE)[0])
def machine(code):
    u=Uc(UC_ARCH_X86,UC_MODE_32)
    for at,size in [(BASE,4096),(DATA,4096),(STACK-0x8000,0x10000)]:u.mem_map(at,size)
    u.mem_write(BASE,code);return u
def put(u,at,value):u.mem_write(at,struct.pack('<I',value&0xffffffff))
def memory(u):return int.from_bytes(u.mem_read(DATA,4),'little')
def init(u,item,old,compare,source,seed,interrupts):
    rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
    mem=item['memory'];assert not mem['index'] and mem['base'] in ['ecx','esi']
    values[mem['base']]=DATA-mem['displacement'];values['eax']=compare;values[item['source_register']]=source
    flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
    for n,r in REGS.items():u.reg_write(r,values[n])
    u.reg_write(UC_X86_REG_EFLAGS,flags);put(u,DATA,old)
    return values,flags
def snapshot(u):return {**{n:u.reg_read(r) for n,r in REGS.items()},'flags':u.reg_read(UC_X86_REG_EFLAGS),'memory':memory(u)}
def core(item,cli):
    operand=item['asm'].split('cmpxchg ',1)[1].rsplit(', ',1)[0];src=item['source_register']
    body=f'cmp eax,{operand}; jne failed; mov {operand},{src}; jmp finish; failed: mov eax,{operand}; mov {operand},eax; finish:'
    if cli:
        body='pushfd; cli; push edi; '+body+' pushfd; pop edi; and edi,0x8d5; and dword ptr [esp+4],0xfffff72a; or [esp+4],edi; pop edi; popfd;'
    return body,assemble(body)

def inventory():
    rows=[];images={};contexts={};md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True
    for path in sorted((ROOT/'kernel-386-v14').glob('*.static.json')):
        m=json.loads(path.read_text());items=[x for x in m['items'] if x['op']=='cmpxchg']
        if not items:continue
        data=(ROOT/'kernel-386-v14/source'/m['name']).read_bytes();assert hashlib.sha256(data).hexdigest()==m['source_sha256']
        p=pefile.PE(data=data);images[m['name']]=p
        decoded={}
        for s in p.sections:
            if s.Characteristics&0x20000000:decoded.update((i.address,i) for i in md.disasm(s.get_data(),s.VirtualAddress) if i.id)
        addresses=sorted(decoded)
        for x in items:
            at=x['rva'];j=bisect.bisect_left(addresses,at);following=decoded.get(at+x['size']);target=None
            if following and following.mnemonic=='jne' and following.operands[0].type==2:target=following.operands[0].imm
            kind=category(m['name'],at,target)
            before=max(0,j-10);after=min(len(addresses),j+12)
            context=[{'rva':hex(a),'bytes':decoded[a].bytes.hex(),'asm':decoded[a].mnemonic+' '+decoded[a].op_str} for a in addresses[before:after]]
            loop_end=following.address+following.size if kind=='unconditional_exchange_loop' else None
            row={'module':m['name'],'rva':at,'rva_hex':hex(at),'locked':x['bytes'].startswith('f0'),
                 'original_instruction':x['asm'],'bytes':x['bytes'],'category':kind,'retry_target':hex(target) if target is not None else None,
                 'source_sha256':hashlib.sha256(data).hexdigest(),'item':x,'context':context,
                 'original_loop_bytes':p.get_data(at,loop_end-at).hex() if loop_end else None,
                 'arithmetic_inc_dec_add_fold_approved':False}
            rows.append(row);print(m['name'],hex(at),kind,flush=True) if kind!='unconditional_exchange_loop' else None
    return rows,images

def semantic_tests(rows):
    cases={'cli_compare_exchange':0,'unprotected_compare_exchange_without_interference':0,'exchange_loop_to_xchg':0};prototypes={}
    for row in rows:
        item=row['item'];refcode=bytes.fromhex(item['bytes']);ref=machine(refcode)
        variants=[]
        for protected in [True,False]:
            asm,code=core(item,protected);variants.append((protected,machine(code),len(code)))
            prototypes.setdefault(item['asm']+(' / CLI' if protected else ' / no CLI'),{'assembly':asm,'bytes':code.hex(),'size':len(code)})
        original_loop=machine(bytes.fromhex(row['original_loop_bytes'])) if row['original_loop_bytes'] else None
        xchgcode=assemble('mov eax,edx; xchg dword ptr [ecx],eax; cmp eax,eax;') if original_loop else None
        exchange=machine(xchgcode) if xchgcode else None
        for seed,old in enumerate(EDGES):
            source=EDGES[(seed+3)%len(EDGES)]
            for equal in [False,True]:
                compare=old if equal else old^0x87654321
                for interrupts in [False,True]:
                    init(ref,item,old,compare,source,seed,interrupts);ref.emu_start(BASE,BASE+len(refcode),count=1);want=snapshot(ref)
                    for protected,u,size in variants:
                        init(u,item,old,compare,source,seed,interrupts);u.emu_start(BASE,BASE+size,count=100)
                        assert snapshot(u)==want,(row['module'],row['rva_hex'],protected,seed,equal,interrupts,snapshot(u),want)
                        cases['cli_compare_exchange' if protected else 'unprotected_compare_exchange_without_interference']+=1
                    if original_loop:
                        init(original_loop,item,old,compare,source,seed,interrupts)
                        original_loop.emu_start(BASE,BASE+len(bytes.fromhex(row['original_loop_bytes'])),count=20)
                        init(exchange,item,old,compare,source,seed,interrupts);exchange.emu_start(BASE,BASE+len(xchgcode),count=10)
                        assert snapshot(original_loop)==snapshot(exchange),(row['module'],row['rva_hex'],seed,equal,interrupts)
                        cases['exchange_loop_to_xchg']+=1
    return cases,prototypes

def interrupt_test(protected):
    item={'asm':'cmpxchg dword ptr [ecx], edx','source_register':'edx','memory':{'base':'ecx','index':'','displacement':0}}
    asm,code=core(item,protected);u=machine(code);init(u,item,0,0,1,0,True)
    md=Cs(CS_ARCH_X86,CS_MODE_32);instructions=list(md.disasm(code,BASE));cmp_at=next(i.address for i in instructions if i.mnemonic=='cmp')
    state={'pending':False,'injected':False,'deferred':False}
    def hook(cpu,pc,size,data):
        if pc==cmp_at:state['pending']=True;return
        if state['pending'] and not state['injected']:
            if cpu.reg_read(UC_X86_REG_EFLAGS)&0x200:
                put(cpu,DATA,99);state['injected']=True
            else:state['deferred']=True
    u.hook_add(UC_HOOK_CODE,hook);u.emu_start(BASE,BASE+len(code),count=100)
    if state['pending'] and not state['injected']:
        assert u.reg_read(UC_X86_REG_EFLAGS)&0x200;put(u,DATA,99);state['injected']=True
    state.update(final_memory=memory(u),eax=u.reg_read(UC_X86_REG_EAX),zf=bool(u.reg_read(UC_X86_REG_EFLAGS)&0x40))
    assert state['final_memory']==(99 if protected else 1)
    return state

def counter_tests(images):
    p=images['win32k.sys'];results=[]
    for at,delta in [(0xc3470,1),(0xc3494,-1)]:
        start=at-11;raw=p.get_data(start,17)
        assert raw[:2]==bytes.fromhex('8b01') and raw[2:7]==bytes.fromhex('25ff7fffff')
        assert raw[9]==(0x42 if delta==1 else 0x4a) and raw[10]==0x90 and raw[11:14]==bytes.fromhex('0fb111')
        for old in [0,1,0x7fff,0x8000,0x8005,0xffffffff]:
            u=machine(raw);put(u,DATA,old);u.reg_write(UC_X86_REG_ECX,DATA);u.reg_write(UC_X86_REG_ESP,STACK)
            # Stop before RET on success, or at the slow-path entry on failure.
            ends={BASE+16,BASE+17}
            def hook(cpu,pc,size,data):
                if pc in ends:cpu.emu_stop()
            u.hook_add(UC_HOOK_CODE,hook);u.emu_start(BASE,BASE+18,count=30)
            slow=u.reg_read(UC_X86_REG_EIP)==BASE+17
            assert slow==bool(old&0x8000)
            naive=(old+delta)&0xffffffff
            results.append({'site':hex(at),'operation':'inc' if delta==1 else 'dec','old':hex(old),
                            'original_takes_slow_path':slow,'original_memory':hex(memory(u)),
                            'blind_lock_arithmetic_memory':hex(naive),'blind_substitution_changes_behavior':memory(u)!=naive})
    assert any(r['blind_substitution_changes_behavior'] for r in results)
    return results

def afd_guarded_increment_test(images):
    original=images['afd.sys'].get_data(0x2c0,62)
    assert original[-3:]==bytes.fromhex('c20400')
    asm='''push ebp; mov ebp,esp; sub esp,0xc; push esi; push edi;
    mov esi,[ebp+8]; add esi,4; pushfd; cli;
    mov edi,[esi]; test edi,edi; jz done;
    lea edx,[edi+1]; mov eax,edi; mov ecx,esi; lock inc dword ptr [esi];
    done: popfd; test edi,edi; pop edi; pop esi; mov esp,ebp;
    setg al; pop ebp; ret 4;'''
    candidate=assemble(asm);ref=machine(original);u=machine(candidate);stop=BASE+0x300;cases=0
    rng=random.Random(386);inputs=EDGES+[rng.getrandbits(32) for _ in range(256)]
    for seed,old in enumerate(inputs):
        for interrupts in [False,True]:
            values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
            flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
            for cpu in [ref,u]:
                for n,r in REGS.items():cpu.reg_write(r,values[n])
                cpu.reg_write(UC_X86_REG_EFLAGS,flags);put(cpu,STACK,stop);put(cpu,STACK+4,DATA-4);put(cpu,DATA,old)
                cpu.emu_start(BASE,stop,count=100)
                assert cpu.reg_read(UC_X86_REG_EIP)==stop
            assert snapshot(ref)==snapshot(u),(hex(old),interrupts,snapshot(ref),snapshot(u))
            assert memory(u)==((old+1)&0xffffffff if old else 0)
            cases+=1
    (OUT/'afd-guarded-increment.asm').write_text('; Study only. Resident writable RAM; one CPU; CPU/paging wrappers excluded.\n'+asm+'\n')
    return {'cases':cases,'original_rva':'0x2c0','cmpxchg_rva':'0x2e9','original_bytes':original.hex(),
            'candidate_bytes':candidate.hex(),'original_size':len(original),'candidate_size':len(candidate),
            'registers_flags_stack_return_and_counter_match':True,'zero_is_not_incremented':True,
            'original_if_restored':True,'performance_benchmarked':False,'installed':False,'passed':True}

def main():
    OUT.mkdir(exist_ok=True);cached='--cached' in sys.argv
    if cached:
        rows=json.loads((OUT/'sites.json').read_text());images={};previous=json.loads((OUT/'results.json').read_text())
        for row in rows:
            name=row['module'];data=(ROOT/'kernel-386-v14/source'/name).read_bytes()
            assert hashlib.sha256(data).hexdigest()==row['source_sha256']
            if name not in images:images[name]=pefile.PE(data=data)
            target=int(row['retry_target'],16) if row['retry_target'] else None
            row['category']=category(name,row['rva'],target)
            for protected in [False,True]:
                asm,code=core(row['item'],protected);key=row['item']['asm']+(' / CLI' if protected else ' / no CLI')
                assert previous['prototypes'][key]['bytes']==code.hex()
        cases=previous['semantic_cases'];prototypes=previous['prototypes']
    else:
        rows,images=inventory();cases,prototypes=semantic_tests(rows)
    assert len(rows)==113
    interrupts={str(x):interrupt_test(x) for x in [False,True]}
    counters=counter_tests(images);categories=collections.Counter(r['category'] for r in rows)
    afd=afd_guarded_increment_test(images)
    for row in rows:row['guarded_arithmetic_prototype_passed']=row['category']=='increment_if_nonzero'
    result={'sites':len(rows),'locked':sum(r['locked'] for r in rows),'unlocked':sum(not r['locked'] for r in rows),
            'categories':dict(categories),'unconditional_single_instruction_arithmetic_replacements_approved':0,'semantic_cases':cases,
            'interrupt_interleaving_counterexamples':interrupts,'masked_reference_count_cases':counters,
            'prototypes':prototypes,'afd_guarded_increment':afd,'semantic_tests_reused_for_identical_sources_and_core_bytes':cached,
            'active_vm_modified':False,'boot_test_performed':False,'integration_requires_boot_and_paging_tests':True,
            'domain':'Prototype commit stage only: resident writable ordinary RAM, one CPU, no NMI/DMA writers. CPU selector, paging/COW preparation and PE detours are excluded and must be retained for installation.',
            'references':['https://intel.github.io/SDM/instruction/CMPXCHG.html','https://intel.github.io/SDM/instruction/XCHG.html',
                          'https://cdrdv2-public.intel.com/874240/325462-090-sdm-vol-1-2abcd-3abcd-4.pdf'],
            'passed':True}
    (OUT/'sites.json').write_text(json.dumps(rows,indent=2)+'\n')
    with (OUT/'sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['module','rva_hex','locked','original_instruction','category','retry_target','arithmetic_inc_dec_add_fold_approved']
        writer=csv.DictWriter(f,fields,extrasaction='ignore');writer.writeheader();writer.writerows(rows)
    (OUT/'results.json').write_text(json.dumps(result,indent=2)+'\n')
    (OUT/'prototype-cores.asm').write_text('\n\n'.join('; '+name+'\n'+x['assembly'].replace(';',';\n') for name,x in prototypes.items())+'\n')
    print(json.dumps({k:v for k,v in result.items() if k not in ['prototypes','masked_reference_count_cases']},indent=2),flush=True)
if __name__=='__main__':main()
