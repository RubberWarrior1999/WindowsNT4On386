"""Separate whole-window affine research; all existing references stay immutable."""
from pathlib import Path
import json,hashlib
R=Path(__file__).resolve().parent;O=R/'superopt-v34'
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def main():
    O.mkdir(exist_ok=True)
    files=list(R.glob('*v33.py'))+list(R.glob('*v32.py'))+[R/'superopt_v31.py',R/'superopt_model_v31.py']
    files += [R/'superopt-v33/hot-candidates.json',R/'superopt-v33/transfer-candidates.json',R/'superopt-v33/pareto.json',R/'superopt-v33/timing.json']
    data=dict(reference=[dict(path=str(p),sha256=sha(p)) for p in files],separate_revision=True,OS_integration=False)
    p=O/'reference-hashes.json'
    if p.exists():assert json.loads(p.read_text())==data
    else:p.write_text(json.dumps(data,indent=2)+'\n')
    print('v34 isolated reference snapshot ready',flush=True)
if __name__=='__main__':main()
