"""Seal v43 evidence and sources; test disks are disposable, never references."""
from v43_common import *

def main():
    assert read(OUT/'regressions-closure.json')['passed'] and read(OUT/'preservation.json')['passed']
    assert (OUT/'INFORME-CIERRE-ES.md').exists()
    files=[p for p in ROOT.glob('*v43*') if p.is_file()]
    excluded={'.img','.iso','.vhd','.vhdx','.vmdk','.qcow','.qcow2','.pyc'}
    files += [p for p in OUT.rglob('*') if p.is_file() and p.suffix.lower() not in excluded and '__pycache__' not in p.parts and p.name!='EVIDENCE-SEAL.json' and not p.name.endswith('.publishing')]
    rows=[]
    for p in sorted(set(files)):
        rows.append(dict(path=str(p.relative_to(ROOT)),size=p.stat().st_size,sha256=sha(p)))
    emit('EVIDENCE-SEAL.json',dict(artifacts=rows,production_eligible=False,new_binary_replacements_integrated=0,RAS_kernel_implementation=False,
        test_media_included=False,raw_RAM_and_traces_included=True,previous_references_verified=True,scope='NT4 v43 bounded research, five qualified CPU profiles; all unclosed contracts remain pending'))
    seal=read(OUT/'EVIDENCE-SEAL.json');assert all(sha(ROOT/r['path'])==r['sha256'] for r in seal['artifacts'])
    print('V43 sealed and verified',len(rows),'artifacts;',sum(r['size']for r in rows),'bytes; 0 production substitutions',flush=True)

if __name__=='__main__':main()
