"""Execute real generated static stubs against native instruction semantics."""
from pathlib import Path
import sys,json,struct,random,collections
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from unicorn import Uc,UC_ARCH_X86,UC_MODE_32,UC_HOOK_CODE
from unicorn.x86_const import *
from test_cpu_family_v13 import model_cpu,PROFILES
OUT=ROOT/'kernel-386-v14';STACK=0x72010000;REFCODE=0x61000000
REGS={'eax':UC_X86_REG_EAX,'ecx':UC_X86_REG_ECX,'edx':UC_X86_REG_EDX,'ebx':UC_X86_REG_EBX,
      'esp':UC_X86_REG_ESP,'ebp':UC_X86_REG_EBP,'esi':UC_X86_REG_ESI,'edi':UC_X86_REG_EDI}
def put(u,at,value):u.mem_write(at,struct.pack('<I',value&0xffffffff))
def rebased(p,base):
    b=bytearray(p.get_memory_mapped_image());delta=base-p.OPTIONAL_HEADER.ImageBase
    for block in p.DIRECTORY_ENTRY_BASERELOC:
        for e in block.entries:
            if e.type==3:struct.pack_into('<I',b,e.rva,(int.from_bytes(b[e.rva:e.rva+4],'little')+delta)&0xffffffff)
    return bytes(b)
class Fixture:
    def __init__(self,name,profile,basecase,allow_paging=False,kernel_name=None):
        self.meta=json.loads((OUT/(name+'.static.json')).read_text());self.name=name;self.profile=profile
        self.kname=name if self.meta['kernel'] else kernel_name or 'ntoskrnl.exe'
        self.kmeta=json.loads((OUT/(self.kname+'.static.json')).read_text())
        self.kold=json.loads((ROOT/'kernel-386-v13'/(self.kname+'.manifest.json')).read_text())
        kp=pefile.PE(str(OUT/self.kname));p=kp if self.meta['kernel'] else pefile.PE(str(OUT/name))
        self.kbase=0x80100000+basecase*0x400000;self.base=self.kbase if self.meta['kernel'] else 0x90000000+basecase*0x10000000
        self.original=pefile.PE(str(OUT/'source'/name));self.oldimage=rebased(self.original,self.base)
        self.original_relocs={e.rva for b in self.original.DIRECTORY_ENTRY_BASERELOC for e in b.entries if e.type}
        self.u=Uc(UC_ARCH_X86,UC_MODE_32);self.pages=set()
        self.map(self.kbase,kp.OPTIONAL_HEADER.SizeOfImage);self.u.mem_write(self.kbase,rebased(kp,self.kbase))
        if not self.meta['kernel']:self.map(self.base,p.OPTIONAL_HEADER.SizeOfImage);self.u.mem_write(self.base,rebased(p,self.base))
        self.map(STACK-0x10000,0x20000);self.map(0,4096)
        self.ex={x.name.decode():x.address for x in kp.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
        if not self.meta['kernel']:
            if 'via_win32k' in self.meta['helpers']:
                wm=json.loads((OUT/'win32k.sys.static.json').read_text());wp=pefile.PE(str(OUT/'win32k.sys'));wb=0xb1000000+basecase*0x1000000
                self.map(wb,wp.OPTIONAL_HEADER.SizeOfImage);self.u.mem_write(wb,rebased(wp,wb));via=self.meta['helpers']['via_win32k']
                put(self.u,self.base+via['anchor_iat_rva'],wb+via['anchor_export_rva'])
                for symbol in ['I386StaticCpuCompatible','I386StaticPrepareWrite']:put(self.u,wb+wm['helpers'][symbol],self.kbase+self.kmeta['helpers'][symbol])
            else:
                for symbol,slot in self.meta['helpers'].items():put(self.u,self.base+slot,self.kbase+self.kmeta['helpers'][symbol])
        self.calls=model_cpu(self.u,profile)
        self.native_entries={self.base+x['native_rva'] for x in self.meta['operations']};self.stop_at=0;self.hit_native=0
        forbidden={self.kbase+self.kold['config']['hook'],self.kbase+self.kold['shim_rva'],self.kbase+self.kold['vga_dispatch_rva']}
        def hook(u,pc,size,data):
            if pc==self.stop_at:u.emu_stop();return
            if pc in self.native_entries:
                self.hit_native+=1;assert not profile['admit'],'486 instruction reached on 386'
            assert pc not in forbidden,'Static operation entered the #UD compatibility handler'
            assert allow_paging or pc!=self.kbase+self.kold['cow_native_mm_rva'],'Unexpected paging call for a writable resident operand'
        self.u.hook_add(UC_HOOK_CODE,hook)
        self.ref=Uc(UC_ARCH_X86,UC_MODE_32);self.refpages=set();self.mapref(REFCODE,4096)
    def map(self,at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in self.pages:self.u.mem_map(page,4096);self.pages.add(page)
    def mapref(self,at,size):
        for page in range(at&~4095,(at+size+4095)&~4095,4096):
            if page not in self.refpages:self.ref.mem_map(page,4096);self.refpages.add(page)
    def trial(self,item,operation,seed,direct=False):
        u=self.u;ref=self.ref;rng=random.Random(seed);values={n:rng.getrandbits(32) for n in REGS};values['esp']=STACK
        source=item.get('source_register');initial=[0,1,0x7fffffff,0xffffffff][seed%4]
        if source:values[source]=[1,0xffffffff,0x80000000,0x7fffffff][seed%4]
        dest=None
        if 'memory' in item:
            mem=item['memory'];disp=mem['displacement']&0xffffffff
            if any(item['rva']+n in self.original_relocs for n in range(item['size'])):
                disp=(disp+self.base-self.original.OPTIONAL_HEADER.ImageBase)&0xffffffff
            base=mem['base'];index=mem['index'];scale=mem['scale']
            for reg in {base,index}-{'','esp'}:values[reg]=0x11002000 if reg==index else 0x81002000
            if base and base!='esp' and base!=index:
                values[base]=(0x81003040-disp-(values[index]*scale if index else 0))&0xffffffff
            dest=(disp+(values[base] if base else 0)+(values[index]*scale if index else 0))&0xffffffff
            assert 0x10000<=dest<0xfffffffc and not 0x7fff0000<=dest<0x80000000,(self.name,item,hex(dest))
            assert not STACK-0x1000<=dest<STACK, 'Operand aliases the trampoline stack'
            self.map(dest,4);self.mapref(dest,4);put(u,dest,initial);put(ref,dest,initial)
            for address in {dest,(dest+3)&0xffffffff}:
                pd=0xc0300000+(address>>22)*4;pt=0xc0000000+((address>>10)&0x3ffffc)
                self.map(pd,4);self.map(pt,4);put(u,pd,0x1000007);put(u,pt,0x1000007 if address<0x80000000 else 0x1000003)
        flags=2|((seed*0x357)&0xed5)
        for n,reg in REGS.items():u.reg_write(reg,values[n]);ref.reg_write(reg,values[n])
        for cpu in [u,ref]:cpu.reg_write(UC_X86_REG_EFLAGS,flags)
        u.mem_write(0x138,bytes([3 if self.profile['admit'] else 4]))
        u.mem_write(self.kbase+self.ex['KeNumberProcessors'],b'\x01');put(u,self.kbase+self.ex['MmUserProbeAddress'],0x7fff0000)
        original=self.oldimage[item['rva']:item['rva']+item['size']]
        ref.mem_write(REFCODE,original);ref.emu_start(REFCODE,REFCODE+len(original),count=1)
        self.hit_native=0
        if direct:
            start=self.base+item['rva'];self.stop_at=start+item['size']
        else:start=self.base+operation['stub_rva'];self.stop_at=start+operation['stub_size']
        u.emu_start(start,self.stop_at+1,count=1500)
        assert u.reg_read(UC_X86_REG_EIP)==self.stop_at,(self.name,item,hex(u.reg_read(UC_X86_REG_EIP)))
        for n,reg in REGS.items():
            if direct and n==source:continue # Dead output is intentionally not materialized.
            assert u.reg_read(reg)==ref.reg_read(reg),(self.name,hex(item['rva']),self.profile['name'],seed,n,hex(u.reg_read(reg)),hex(ref.reg_read(reg)))
        assert u.reg_read(UC_X86_REG_EFLAGS)==ref.reg_read(UC_X86_REG_EFLAGS),(self.name,item,'flags')
        if dest is not None:assert bytes(u.mem_read(dest,4))==bytes(ref.mem_read(dest,4)),(self.name,item,'memory')
        if not direct:assert self.hit_native==(0 if self.profile['admit'] else 1)

def structural(meta):
    p=pefile.PE(str(OUT/meta['name']));windows=meta['windows']
    for w in windows:
        if 'short_island_rva' in w:
            raw=p.get_data(w['start'],2);assert raw[0]==0xeb
            island=w['start']+2+int.from_bytes(raw[1:2],'little',signed=True);assert island==w['short_island_rva']
            raw=p.get_data(island,5);assert raw[0]==0xe9 and island+5+int.from_bytes(raw[1:],'little',signed=True)==w['trampoline_rva']
        else:
            raw=p.get_data(w['start'],5);assert raw[0]==0xe9 and w['start']+5+int.from_bytes(raw[1:],'little',signed=True)==w['trampoline_rva']
    for x in meta['direct_optimizations']:
        assert p.get_data(x['rva'],len(bytes.fromhex(x['new_bytes']))).hex()==x['new_bytes']
        assert x['proof']['safe']
        for dead in x['removed_dead_instructions']:assert p.get_data(dead['rva'],len(bytes.fromhex(dead['new_bytes']))).hex()==dead['new_bytes']
    assert len(meta['operations'])+len(meta['direct_optimizations'])==len(meta['items'])

def main():
    report=[]
    for path in sorted(OUT.glob('*.static.json')):
        m=json.loads(path.read_text());structural(m);cases=0
        ops={x['rva']:x for x in m['operations']};direct={x['rva']:x for x in m['direct_optimizations']}
        for basecase in [0,1]:
            for profile in [PROFILES[0],PROFILES[2]]:
                fixture=Fixture(m['name'],profile,basecase)
                for item in m['items']:
                    for seed in range(4):fixture.trial(item,ops.get(item['rva']),seed,item['rva'] in direct);cases+=1
        result={'module':m['name'],'cases':cases,'sites':len(m['items']),'lock_add_sites':len(direct),
                'both_cpu_routes_and_two_load_bases':True,'kernel_ud_not_entered':True,'passed':True}
        report.append(result);print(result,flush=True)
    (ROOT/'reports/kernel-386-v14-static-tests.json').write_text(json.dumps(report,indent=2)+'\n')
if __name__=='__main__':main()
