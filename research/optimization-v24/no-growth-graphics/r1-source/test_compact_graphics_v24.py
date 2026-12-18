"""Rebased initialization, both CPU routes, BSWAP pairs, COW and exact faults."""
from compact_graphics_v24 import *
import test_second_pass_v23 as t
from unicorn.x86_const import UC_X86_REG_EFLAGS,UC_X86_REG_EIP
PREP={};INITIALIZERS=0

def prepare(variant,optimized):
    k=(variant,optimized)
    if k in PREP:return PREP[k]
    old=t.prepare(variant);folder=DEST/('fixture-'+variant+('-compact' if optimized else '-reference'));(folder/'source').mkdir(parents=True,exist_ok=True)
    for name in ['ntoskrnl.exe','ntkrnlmp.exe','win32k.sys','vga.dll']:
        key='up-win32k.sys' if name=='win32k.sys' and variant=='up' else name
        t.shutil.copyfile(DEST/key if optimized and key in KEYS else old/name,folder/name)
        t.shutil.copyfile(old/(name+'.static.json'),folder/(name+'.static.json'));t.shutil.copyfile(old/'source'/name,folder/'source'/name)
    PREP[k]=folder;return folder

def initialize(f,key,base):
    global INITIALIZERS
    info=json.loads((DEST/(key+'.json')).read_text());d=info['details'];u=f.u
    u.mem_write(0x138,bytes([3 if f.profile['admit'] else 4]));u.mem_write(f.kbase+f.ex['KeNumberProcessors'],b'\x01')
    rng=t.random.Random(2440+base);values={n:rng.getrandbits(32) for n in t.REGS};values['esp']=t.STACK
    for flags in [2,0xed7]:
        for n,r in t.REGS.items():u.reg_write(r,values[n])
        u.reg_write(UC_X86_REG_EFLAGS,flags);f.stop_at=base+d['original_entry_rva'];u.emu_start(base+d['entry_rva'],f.stop_at+1,count=1000)
        assert u.reg_read(UC_X86_REG_EIP)==f.stop_at
        assert all(u.reg_read(r)==values[n] for n,r in t.REGS.items()) and u.reg_read(UC_X86_REG_EFLAGS)==flags,(key,'entry ABI')
        INITIALIZERS+=1
    if 'win32k' in key:
        assert int.from_bytes(u.mem_read(base+d['slot_rva'],4),'little')==f.kbase+f.kmeta['helpers']['I386StaticCpuCompatible']
        expected=bytes.fromhex(d['guard_386_bytes']) if f.profile['admit'] else b'\xff\x93'+struct.pack('<I',d['slot_rva'])+bytes.fromhex('85c00f8480000000')
        assert bytes(u.mem_read(base+d['guard_rva'],14))==expected,(key,'guard cache')
    elif f.profile['admit']:
        assert all(bytes(u.mem_read(base+r,5))==core.relative(0xe9,r,r+37) for r in d['selector_stubs'])

def fixture(name,key,profile,basecase,variant,report,overlay=True,paging=False):
    t.base.OUT=prepare(variant,overlay);f=t.Fixture(name,profile,basecase,allow_paging=paging,kernel_name='ntkrnlmp.exe' if variant=='mp' else 'ntoskrnl.exe')
    if overlay:
        if key=='vga.dll':
            via=f.meta['helpers']['via_win32k'];wb=int.from_bytes(f.u.mem_read(f.base+via['anchor_iat_rva'],4),'little')-via['anchor_export_rva']
            initialize(f,'up-win32k.sys' if variant=='up' else 'win32k.sys',wb)
        initialize(f,key,f.base)
    return f

def main():
    report=json.loads((SECOND/'overlay.json').read_text());report['modules']=[r for r in report['modules'] if r['module'] in KEYS]
    report['patch_records']=[];report['pairs']=[r for r in report['pairs'] if r['module'] in KEYS]
    t.fixture=fixture;generic=pairs=faults=bts_cases=0
    for module in report['modules']:
        key=module['module'];variant='mp' if key=='win32k.sys' else 'up';name='win32k.sys' if 'win32k' in key else key
        meta=json.loads(META[key].read_text());ops={x['rva']:x for x in meta['operations']};first={x['first_rva'] for x in report['pairs'] if x['module']==key}
        for bc in [0,1]:
            for profile in t.PROFILES:
                f=fixture(name,key,profile,bc,variant,report)
                for item in meta['items']:
                    if item['rva'] in first or item['rva'] not in ops or ops[item['rva']]['operation']!='bswap':continue
                    for seed in range(4):f.trial(item,ops[item['rva']],seed);generic+=1
                for pair in report['pairs']:
                    if pair['module']==key:
                        for seed in range(6):t.pair_trial(f,pair,seed);pairs+=1
        for pair in report['pairs']:
            if pair['module']==key:
                for seed in range(6):t.pair_fault(key,variant,pair,seed,report);faults+=1
        if module.get('shared_bts_guard'):
            bm=json.loads((ROOT/'cas-folds-v22'/('win32k-'+variant+'.json')).read_text())
            for bc in [0,1]:
                for profile in t.PROFILES:
                    f=fixture(name,key,profile,bc,variant,report,paging=True)
                    for site in bm['call_sites']:
                        at=site['rva'] if isinstance(site,dict) else site
                        for old,expected,desired in [(7,7,0x8007),(0x10007,7,0x8007),(0x8007,0x8007,0x8007),(7,7,9)]:t.bts.bts_trial(f,bm,at,old,expected,desired);bts_cases+=1
                f=fixture(name,key,t.PROFILES[0],bc,variant,report,paging=True)
                for mode in ['cow','failure','retry_failure']:
                    for change in [None,0x10007,0x8007]:t.bts.bts_trial(f,bm,0x5db5,7,7,0x8007,mode=mode,change=change);bts_cases+=1
        print(key,'compact graphics semantics passed',flush=True)
    result=dict(passed=True,generic_bswap_cases=generic,pair_cases=pairs,exact_fault_context_cases=faults,COW_fullword_guarded_BTS_cases=bts_cases,initializer_ABI_cases=INITIALIZERS,cpu_profiles=len(t.PROFILES),two_load_bases=True,file_growth=0,production_installed=False)
    (DEST/'tests.json').write_text(json.dumps(result,indent=2)+'\n');print(result,flush=True)

if __name__=='__main__':main()
