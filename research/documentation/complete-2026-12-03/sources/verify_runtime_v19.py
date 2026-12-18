"""v19 boot regression plus explicit FAX workload limitation."""
from pathlib import Path
import sys,json
ROOT=Path(__file__).resolve().parent
if __name__=='__main__':
    source=(ROOT/'verify_runtime_v18.py').read_text().replace("OUT=ROOT/'kernel-386-v18'","OUT=ROOT/'kernel-386-v19'")
    source=source.replace("version='v18'","version='v19'")
    exec(compile(source,str(__file__)+' (unchanged resident code checks)','exec'),{'__file__':str(__file__),'__name__':'__main__'})
    folder=ROOT/'reports'/sys.argv[1];p=folder/'static-runtime-integrity.json';r=json.loads(p.read_text())
    b=json.loads((folder/'result.json').read_text());loaded=any(x['name'].lower()=='faxsvc.exe' for x in b['processes'])
    r.update(exchangeadd_target_process_observed=loaded,
        exchangeadd_boot_limit='Final idle boot is not a fax-service workload. All four FAX caller stubs and both CPU paths have separate CPL3 execution/protection tests.')
    p.write_text(json.dumps(r,indent=2)+'\n')
