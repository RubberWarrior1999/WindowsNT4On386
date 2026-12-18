"""Actual 386 overlays: generic operations, whole CAS loops, VGA fault PCs."""
from second_pass_v23 import *
import test_static_386_v14 as base
from test_static_386_v14 import Fixture,REGS,STACK,REFCODE,put
from test_cpu_family_v13 import PROFILES
import test_static_v15 as loops
import test_cas_folds_v22 as bts
from unicorn import UcError,UC_PROT_READ,UC_PROT_WRITE
from unicorn.x86_const import UC_X86_REG_EFLAGS,UC_X86_REG_EIP
import shutil,random
PREPARED={}


def prepare(variant):
    if variant in PREPARED:return PREPARED[variant]
    folder=SECOND/('fixture-'+variant);(folder/'source').mkdir(parents=True,exist_ok=True)
    for name,key in [('ntoskrnl.exe','ntoskrnl.exe'),('ntkrnlmp.exe','ntkrnlmp.exe'),('win32k.sys','up-win32k.sys' if variant=='up' else 'win32k.sys'),('vga.dll','vga.dll')]:
        shutil.copyfile(OUT/'source'/key,folder/name);shutil.copyfile(META[key],folder/(name+'.static.json'))
        original=ROOT/'kernel-386-v14/source'/name
        if name=='win32k.sys' and variant=='mp':original=ROOT/'reports/iso-v21/mp-modules/source/win32k.sys'
        shutil.copyfile(original,folder/'source'/name)
    PREPARED[variant]=folder;return folder


def apply(f,records):
    for r in records:f.u.mem_write(f.base+r['rva'],bytes.fromhex(r['replacement']))


def fixture(name,key,profile,basecase,variant,report,overlay=True,paging=False):
    base.OUT=prepare(variant);f=Fixture(name,profile,basecase,allow_paging=paging,kernel_name='ntkrnlmp.exe' if variant=='mp' else 'ntoskrnl.exe')
    if overlay and profile['admit']:apply(f,[r for r in report['patch_records'] if r['module']==key])
    # Public kernel fallback called by the shared WIN32K helper also gets the
    # same 386-only prefix changes; its native/public ABI stays untouched.
    if overlay and profile['admit'] and not f.meta['kernel']:
        kkey='ntkrnlmp.exe' if variant=='mp' else 'ntoskrnl.exe'
        for r in report['patch_records']:
            if r['module']==kkey:f.u.mem_write(f.kbase+r['rva'],bytes.fromhex(r['replacement']))
    return f


def cas_loop(f,item,op,seed,equal,interrupts):
    addr=0x81003040;loops.pages(f,addr);rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS}
    assert item['memory']==dict(base='ecx',index='',scale=1,displacement=0)
    old=[0,1,0x7fffffff,0xffffffff][seed%4];values.update(esp=STACK,ecx=addr,edx=0xabcdef01,eax=old if equal else old^0x87654321)
    flags=2|((seed*0x357)&0xcd5)|(0x200 if interrupts else 0)
    window=next(w for w in f.meta['windows'] if item['rva'] in w['items']);raw=f.oldimage[window['start']:window['end']]
    assert raw[-2] in [0x75] and window['start']==item['rva']
    for u in [f.u,f.ref]:
        for n,r in REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags);put(u,addr,old)
    f.ref.mem_write(REFCODE,raw);f.ref.emu_start(REFCODE,REFCODE+len(raw),count=30)
    f.stop_at=f.base+window['end'];f.hit_native=0;f.u.emu_start(f.base+window['start'],f.stop_at+1,count=4000)
    assert f.u.reg_read(UC_X86_REG_EIP)==f.stop_at and loops.state(f.u)==loops.state(f.ref),(f.name,hex(item['rva']),f.profile['name'])
    assert bytes(f.u.mem_read(addr,4))==bytes(f.ref.mem_read(addr,4))


def pair_setup(f,pair,seed,fault=None):
    rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values.update(esp=STACK,esi=0x81003ffc if fault=='read' else 0x81004000,edi=0x81005040,ecx=[0,1,16,31,32,255][seed%6])
    flags=2|((seed*0x357)&0xed5)
    f.u.mem_write(0x138,bytes([3 if f.profile['admit'] else 4]));f.u.mem_write(f.kbase+f.ex['KeNumberProcessors'],b'\x01');put(f.u,f.kbase+f.ex['MmUserProbeAddress'],0x7fff0000)
    for u in [f.u,f.ref]:
        for n,r in REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags)
    f.map(values['esi'],4 if fault=='read' else 8);f.mapref(values['esi'],8)
    f.u.mem_write(values['esi'],b'\x12\x34\x56\x78' if fault=='read' else b'\x12\x34\x56\x78\x9a\xbc\xde\xf0');f.ref.mem_write(values['esi'],b'\x12\x34\x56\x78\x9a\xbc\xde\xf0')
    if fault!='write':f.map(values['edi'],4)
    f.mapref(values['edi'],4);f.ref.mem_write(values['edi'],bytes(4))
    return values


def pair_trial(f,pair,seed):
    values=pair_setup(f,pair,seed);raw=f.oldimage[pair['start_rva']:pair['end_rva']]
    f.ref.mem_write(REFCODE,raw);f.ref.emu_start(REFCODE,REFCODE+len(raw),count=50)
    f.stop_at=f.base+pair['end_rva'];f.hit_native=0;f.u.emu_start(f.base+pair['start_rva'],f.stop_at+1,count=4000)
    assert f.u.reg_read(UC_X86_REG_EIP)==f.stop_at and loops.state(f.u)==loops.state(f.ref),(pair,seed,f.profile['name'],loops.state(f.u),loops.state(f.ref))
    if pair['module']=='vga.dll':assert bytes(f.u.mem_read(values['edi'],4))==bytes(f.ref.mem_read(values['edi'],4))


def pair_fault(key,variant,pair,seed,report):
    snapshots=[];name='win32k.sys' if 'win32k' in key else key;fault='write' if key=='vga.dll' else 'read'
    for optimized in [False,True]:
        f=fixture(name,key,PROFILES[0],0,variant,report,optimized);values=pair_setup(f,pair,seed,fault)
        f.stop_at=f.base+pair['end_rva']
        try:f.u.emu_start(f.base+pair['start_rva'],f.stop_at+1,count=4000)
        except UcError:pass
        else:raise AssertionError('Expected preserved data-fault instruction')
        snapshots.append((f.u.reg_read(UC_X86_REG_EIP),loops.state(f.u)))
    assert snapshots[0]==snapshots[1],(key,pair,snapshots)
    assert snapshots[0][0]==(f.base+pair['fault_tail_rva'] if fault=='write' else f.base+next(w['trampoline_rva'] for w in f.meta['windows'] if pair['first_rva'] in w['items']))


def main():
    report=json.loads((SECOND/'overlay.json').read_text());generic=whole=paired=faults=bts_cases=0
    for module in report['modules']:
        key=module['module'];variant='mp' if key in ['win32k.sys','ntkrnlmp.exe'] else 'up';name='win32k.sys' if 'win32k' in key else key
        meta=json.loads(META[key].read_text());ops={x['rva']:x for x in meta['operations']};active={x['rva'] for x in module['operations']};first_pairs={x['first_rva'] for x in report['pairs'] if x['module']==key}
        for basecase in [0,1]:
            for profile in PROFILES:
                f=fixture(name,key,profile,basecase,variant,report)
                for item in meta['items']:
                    if item['rva'] not in active or item['rva'] in first_pairs:continue
                    op=ops[item['rva']]
                    if op.get('optimization')=='xchg_exchange_loop':
                        for seed in range(2):
                            for equal in [False,True]:
                                for irq in [False,True]:cas_loop(f,item,op,seed,equal,irq);whole+=1
                    else:
                        for seed in range(4):f.trial(item,op,seed);generic+=1
                for pair in report['pairs']:
                    if pair['module']==key:
                        for seed in range(6):pair_trial(f,pair,seed);paired+=1
        for pair in report['pairs']:
            if pair['module']==key:
                for seed in range(6):pair_fault(key,variant,pair,seed,report);faults+=1
        if module.get('shared_bts_guard'):
            bm=json.loads((ROOT/'cas-folds-v22'/('win32k-'+variant+'.json')).read_text())
            for basecase in [0,1]:
                for profile in PROFILES:
                    f=fixture(name,key,profile,basecase,variant,report,paging=True)
                    for site in bm['call_sites']:
                        at=site['rva'] if isinstance(site,dict) else site
                        for old,expected,desired in [(7,7,0x8007),(0x10007,7,0x8007),(0x8007,0x8007,0x8007),(7,7,9)]:bts.bts_trial(f,bm,at,old,expected,desired);bts_cases+=1
                f=fixture(name,key,PROFILES[0],basecase,variant,report,paging=True)
                for mode in ['cow','failure','retry_failure']:
                    for change in [None,0x10007,0x8007]:bts.bts_trial(f,bm,0x5db5,7,7,0x8007,mode=mode,change=change);bts_cases+=1
        print(key,'overlay semantics passed',flush=True)
    result=dict(passed=True,generic_cases=generic,whole_cas_loop_cases=whole,merged_pair_cases=paired,preserved_fault_context_cases=faults,guarded_bts_cases=bts_cases,
                cpu_profiles=13,two_load_bases=True,no_kernel_ud=True,original_native_486_route=True)
    (SECOND/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)


if __name__=='__main__':main()
