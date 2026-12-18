"""Prioritized native v22 modules, current synthesizer and strict fault proofs."""
from survey_imul_v23 import *


def main():
    modules=[];(EX/'pe-candidates').mkdir(exist_ok=True)
    for source in {x['key']:x for x in json.loads((OUT/'sources.json').read_text())['modules']}.values():
        key=source['key'];data=(OUT/'source'/key).read_bytes();rows=scan(data);filename=core.sha(data)+'-'+key
        (EX/'pe-candidates'/filename).write_bytes(data)
        modules.append(dict(name=key,path=source['path'],aliases=[source['path']],sha256=core.sha(data),candidate_file=filename,multiplications=rows))
        print(key,'multiply sites',len(rows),flush=True)
    inventory=dict(source_iso=str(SOURCE),sha256=SOURCE_SHA,modules=modules)
    (EX/'priority-inventory.json').write_text(json.dumps(inventory,indent=2)+'\n')


if __name__=='__main__':main()
