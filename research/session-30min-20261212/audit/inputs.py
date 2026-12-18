"""Read-only binding to archived NT4 files and the v58 post-initialization RAM snapshot."""
import sys
from pathlib import Path
DEST = Path(__file__).resolve().parent
sys.path.insert(0,str(DEST.parents[1]))
sys.dont_write_bytecode=True
from v59_common import ROOT, OUT, PARENT, pe, sha, read, hashlib, json, struct
from delta_reader_v57 import DeltaDisk, DeltaFAT16
from audit_runtime_interlocked_v55 import Resident
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from collections import Counter

META = PARENT/'atomic-kernel-TF386-r1/reports/run/result.json'
RAM = META.with_name('guest-ram.bin')
PROVIDERS = OUT/'PrepareWrite/zero23-deployment-domain-and-consumer-review.json'
CP = ROOT/read(OUT/'parent-resumption.json')['latest_working_disk_checkpoint']
PROFILE = PARENT/'selection/inline-atomic-caller-priority-201535.json'
ACTIVATION = PARENT/'initialization/current-canonical-code-tables-and-candidate-preservation.json'
FILE_HASH='abf42c8ac2a40b394e33991f969a62fce35017808b62546354b9036529aa461b'
md=Cs(CS_ARCH_X86, CS_MODE_32)
def digest(data):
    return hashlib.sha256(data).hexdigest()

def resident():
    result=read(META)
    cap=Resident.__new__(Resident)
    cap.data=RAM.read_bytes()
    assert digest(cap.data)==result['ram_sha256']==FILE_HASH
    assert result['kernel_present']
    return cap

def providers(only=None):
    census=read(PROVIDERS)
    assert sha(CP)==census['checkpoint_sha256'] and sha(META)==census['source_closed_modulelist_sha256']
    loaded={r['module'].lower(): r['base'] for r in read(META)['loaded_kernel_modules']}
    assert len(loaded)==len(census['providers'])==31
    fs=DeltaFAT16(DeltaDisk(CP,'disk-cas-lab.img'))
    try:
        for p in census['providers']:
            name=p['module']
            assert loaded[name]==p['loaded_base']
            if only and name not in only: continue
            data=fs.content(p['guest_path'])
            assert digest(data)==p['sha256']
            image=pe(data)
            assert image.OPTIONAL_HEADER.SizeOfImage==p['ImageSize']
            if image.OPTIONAL_HEADER.ImageBase!=loaded[name]:
                assert hasattr(image,'DIRECTORY_ENTRY_BASERELOC')
                image.relocate_image(loaded[name])
                assert image.OPTIONAL_HEADER.ImageBase==loaded[name]
            yield p,image
            image.close()
    finally:
        fs.close()

def sections(im):
    for s in im.sections:
        lo=s.VirtualAddress
        n=min(s.SizeOfRawData, s.Misc_VirtualSize or s.SizeOfRawData)
        if n and (s.Characteristics & 0x20000000):
            yield lo,lo+n,s.Name.rstrip(b'\0').decode('latin1')

def output(name,x):
    raw=(json.dumps(x,indent=2,sort_keys=True,ensure_ascii=False)+'\n').encode('utf8')
    path=DEST/name
    if path.exists():
        assert path.read_bytes()==raw, 'preserve previous output'
    else: path.write_bytes(raw)
    print(path.name,len(raw),digest(raw))

if __name__=='__main__':
    cap=resident()
    for p,i in providers():
        name=p['module']
        b=p['loaded_base']
        try: hdr=cap.read(b,2)
        except ValueError: hdr=None
        print(name,hex(b),hdr,','.join(a for _,_,a in sections(i)),sum(v-u for u,v,_ in sections(i)))

