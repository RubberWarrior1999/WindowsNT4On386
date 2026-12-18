from selector_performance_v40 import *
import importlib.util
import inspection_contract_v40 as model

def main():
    assert model.regression();source=(ROOT/'inspection_contract_v40.py').read_bytes();sha=core.sha(source);shared=ROOT.parent/'x86-inspection-state-v1';put(shared/'inspection.py',source);rows=[]
    for row in json.loads((OUT/'methodology-adapters.json').read_text())['projects']:
        project=Path(row['project']);local=project/'inspection-state-v1'
        code=f'''from pathlib import Path
import hashlib,importlib.util
def classify_local(identity,snapshot):
    if identity.get('project')!={project.name!r}:raise ValueError('Foreign project identity')
    file=Path(__file__).resolve().parents[2]/'x86-inspection-state-v1/inspection.py'
    if hashlib.sha256(file.read_bytes()).hexdigest()!={sha!r}:raise ValueError('Changed model requires requalification')
    spec=importlib.util.spec_from_file_location('local_inspection',file);m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);assert m.regression()
    return m.classify(snapshot)
'''
        put(local/'adapter.py',code.encode());put(local/'README.md',b'# Passive inspection contract\n\nUninitialized module lists, absent pages, transient loader structures and inspector exceptions remain UNKNOWN. Do not fault pages in, invent bytes or count this as Windows failure or validation success. Independently attested guest failures remain separate evidence even when another inspector fails. Run the local adapter before acceptance; this file does not automatically retrofit historical launchers. No guest certificates or CPU frequencies are inherited.\n')
        spec=importlib.util.spec_from_file_location('adapter40',local/'adapter.py');a=importlib.util.module_from_spec(spec);spec.loader.exec_module(a);assert not a.classify_local(dict(project=project.name),dict(loader_transient=True,required_tests_passed=True))['validation_passed'];rows.append(dict(project=project.name,local_regression_passed=True,historical_launchers_automatically_rewritten=False))
    atomic_json(OUT/'inspection-adapter-regression.json',dict(passed=True,projects=rows,model_sha256=sha))
    print('Ten independent inspector-state adapters passed',flush=True)

if __name__=='__main__':main()
