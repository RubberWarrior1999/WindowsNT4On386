"""Capture actual selector writes and per-byte-variant frequencies in a new clone."""
import profile_directed_v37 as prior
from superopt_v37 import ROOT,atomic_json,core,instructions
from pathlib import Path
import json,os,sys
REV=os.environ.get('NT4_LAYERS38_TAG','');assert REV in ['', '-r2']
OUT=ROOT/'superopt-v38';TAG='-layers'+REV
prior.OUT=OUT;prior.TAG=TAG;p=prior.p;p.OUT=OUT;p.TAG=TAG;p.LAB=ROOT/'superopt-v37/workload-lab';p.RUNTIME=OUT/('profile-runtime'+REV);p.VM=p.RUNTIME/'vm';p.CONFIG=OUT/('runtime-targets'+TAG+'.txt');p.REPORT='v38-byte-layers-USER32-NTVDM'+REV

def layer_config():
    import pefile
    raw=(OUT/'loaded-payloads/user32.dll').read_bytes();pe=pefile.PE(data=raw);manifest_path=ROOT/'maxperf-v30/revision2/profile386/full/user32.dll.json';m=json.loads(manifest_path.read_text());assert core.sha(raw)==m['output_sha256']
    base=pe.OPTIONAL_HEADER.ImageBase;image=p.profiler.rebased(pe,base);entry=m['entry_rva'];stub=image[entry:entry+m['stub_size']];ii=instructions(stub)
    locate=lambda predicate:entry+next(i.address for i in ii if predicate(i))
    writer=locate(lambda i:bytes(i.bytes)==bytes.fromhex('f3a4'));compat=locate(lambda i:i.mnemonic=='cld');native=locate(lambda i:bytes(i.bytes)==bytes.fromhex('c7450002000000'));finish=locate(lambda i:i.mnemonic=='popal');state=m['state_rva']
    targets=[dict(rva=0x222fc,n=11,role='joint USER32 window')]+[dict(rva=r['rva'],n=r['bytes'],role='existing selector consumer',replacement=r['replacement']) for r in m['early_rows']]
    lines=[]
    for n,t in enumerate(targets):
        sig=lambda at,size:image[at:at+size].hex();old=sig(t['rva'],t['n']);t.update(id=n,original_on_disk=pe.get_data(t['rva'],t['n']).hex(),expected_loaded_after_relocations=old,pc=base+t['rva'])
        lines.append(f'{n:x} {t["pc"]:x} {t["n"]} {base+entry:x} {base+writer:x} {base+compat:x} {base+native:x} {base+finish:x} {base+state:x} {old} {sig(entry,8)} {sig(writer,2)} {sig(compat,8)} {sig(native,7)} {sig(finish,2)}')
    config=OUT/('byte-layers'+REV+'.txt');config.write_text('\n'.join(lines)+'\n')
    atomic_json(OUT/'layer-config.json',dict(module='user32.dll',file_sha256=core.sha(raw),base=base,ImageSize=pe.OPTIONAL_HEADER.SizeOfImage,PE_timestamp=pe.FILE_HEADER.TimeDateStamp,selector=dict(entry=entry,writer=writer,compatible=compat,native=native,finish=finish,state=state,stub_bytes=stub.hex(),manifest_sha256=core.sha(manifest_path.read_bytes()),CPU_conditions=m['cpu_selection']),targets=targets,watched_spans_not_full_image_dumps=True,frequency_inheritance=False,certificate_inheritance=False))

def prepare():prior.prepare();layer_config()
def run():
    exe=OUT/('observer'+REV)/'86Box.exe';calibration=json.loads((OUT/('layer-calibration'+REV)/'result.json').read_text());assert calibration['passed'] and calibration['exe_sha256']==core.sha(exe.read_bytes())
    os.environ['NT4_LAYERS38_CFG']=str(OUT/('byte-layers'+REV+'.txt'));prior.run(exe,OUT/('observer-calibration'+REV)/'result.json')
if __name__=='__main__':{'prepare':prepare,'run':run,'analyze':prior.analyze}[sys.argv[1]]()
