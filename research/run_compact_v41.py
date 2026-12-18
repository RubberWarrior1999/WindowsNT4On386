"""Optional USER32 page-removal hypothesis under a sustained isolated workload."""
from v41_common import *
import runtime_selectors_v41 as r

def main():
    nested=OUT/'compact-runtime';hyp=next(h for h in read(OUT/'layout-hypotheses.json')['rows'] if h['module']=='user32.dll' and h.get('variant')=='raw-and-virtual');raw=Path(hyp['path']).read_bytes();assert core.sha(raw)==hyp['sha256']
    for cpu in PROFILES:put(nested/'profiles'/cpu['name']/'user32.dll',raw)
    for name in ['observer/86Box.exe','clock-calibration-direct-model/symbol-binding.json','opcode-debit-calibration.json']:put(nested/name,(OUT/name).read_bytes())
    r.OUT=nested;r.LAB=OUT/'workload-lab-r5';folder=r.prepare('am386-dx40','B','compact');r.run(folder)
if __name__=='__main__':main()
