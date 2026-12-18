import hashlib,json,importlib.util
from pathlib import Path
HERE=Path(__file__).resolve().parent
def engine(contract):
    manifest=json.loads((HERE/'manifest.json').read_text())
    if contract.get('project')!=manifest['project']:raise ValueError('Foreign project')
    if len(contract.get('image_sha256',''))!=64 or not contract.get('CPU') or not contract.get('observables') or not contract.get('exceptions'):raise ValueError('Local image/CPU/observables/exception contract required')
    if contract.get('bits') not in (16,32):raise ValueError('Only USE16/USE32')
    for name,expected in manifest['sources'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=expected:raise ValueError('Source changed; revalidation required')
    modules={}
    for name in ['portable_compaction_v58','closure_allocation','helper_dependencies']:
        spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'));m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);modules[name]=m
    return modules
