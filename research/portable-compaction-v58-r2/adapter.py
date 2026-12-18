import hashlib,importlib.util,json,sys
from pathlib import Path
HERE=Path(__file__).resolve().parent
def engine(contract):
    manifest=json.loads((HERE/'manifest.json').read_text())
    if contract.get('project')!=manifest['project']:raise ValueError('Foreign project')
    if contract.get('bits')!=32 or not contract.get('CPU') or not contract.get('observables') or not contract.get('exceptions'):raise ValueError('Local PE32 contract required')
    digest=contract.get('image_sha256','')
    if len(digest)!=64 or any(c not in '0123456789abcdef' for c in digest):raise ValueError('Local SHA256 required')
    for name,h in manifest['sources'].items():
        if hashlib.sha256((HERE/name).read_bytes()).hexdigest()!=h:raise ValueError('Source changed')
    modules={}
    for name in ['portable_compaction_v58','portable_image_compaction_v58','closure_allocation','helper_dependencies']:
        spec=importlib.util.spec_from_file_location(name,HERE/(name+'.py'));m=importlib.util.module_from_spec(spec);sys.modules[name]=m;spec.loader.exec_module(m);modules[name]=m
    return modules
