"""Freeze provenance and import research sources without modifying their projects."""
from pathlib import Path
import hashlib,json
R=Path(__file__).resolve().parent; O=R/'superopt-v33'; O.mkdir(exist_ok=True)
def sha(b):return hashlib.sha256(b).hexdigest()
def main():
    origins=[R.parent/'server2003-hybrid-superopt-v25/engine/hybrid_synthesis.py',
        R.parent/'486-optimization-lab/audit_mov_imul_masks_r2.py',
        R.parent/'486-optimization-lab/test_mov_imul_masks_r2.py',
        R.parent/'win2000-386-plan/diagnostic_and_entry_v56.py',
        R.parent/'win2000-386-plan/certify_constant_facts_v56.py',
        R.parent/'win2000-386-plan/scan_legacy_constants_v56.py']
    d=O/'imported-sources';d.mkdir(exist_ok=True);rows=[]
    for p in origins:
        b=p.read_bytes();q=d/p.name
        if q.exists():assert q.read_bytes()==b
        else:q.write_bytes(b)
        rows.append(dict(source=str(p),sha256=sha(b),snapshot=str(q)))
    source=(origins[0]).read_text().replace('from bench_common import asm','from lea_mov_v28 import assemble\ndef asm(text):return assemble(text,32)')
    p=R/'hybrid_synthesis_v33.py'
    if p.exists():assert p.read_text()==source
    else:p.write_text(source)
    protected=[p for p in R.glob('*v32.py')]+[R/'superopt_v31.py',R/'superopt_model_v31.py',R/'superopt-v32/INFORME-ES.md',R/'superopt-v32/frequency-profile.json',R/'superopt-v32/hot-bench/results.json']
    snapshot=dict(imports=rows,reference=[dict(file=str(p),sha256=sha(p.read_bytes())) for p in protected],
        methods_only=True,foreign_offsets_or_timings_inherited=False,foreign_projects_modified=False)
    p=O/'provenance.json'
    if p.exists():assert json.loads(p.read_text())==snapshot
    else:p.write_text(json.dumps(snapshot,indent=2)+'\n')
    print('v33 isolated sources and reference hashes prepared',flush=True)
if __name__=='__main__':main()
