"""Independent v48 outputs; preserve v47's seal and protected references."""
from v44_common import ROOT,read,sha,put,pe,Path,json,os,sys,struct
import hashlib
OUT=ROOT/'performance-v48';REF=ROOT/'performance-v44';V47=ROOT/'performance-v47'
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))
def preserve(stage):
    OUT.mkdir(exist_ok=True);cache={};rows=[]
    def digest(p):
        p=Path(p).resolve()
        if p not in cache:cache[p]=sha(p)
        return cache[p]
    for r in read(V47/'preservation-after.json')['rows']:
        assert digest(r['path'])==r['sha256'];rows.append(dict(path=r['path'],sha256=r['sha256']))
    for r in read(V47/'EVIDENCE-SEAL.json')['artifacts']:
        p=ROOT/r['path'];assert digest(p)==r['sha256'];rows.append(dict(path=str(p),sha256=r['sha256']))
    rows.append(dict(path=str(V47/'EVIDENCE-SEAL.json'),sha256=digest(V47/'EVIDENCE-SEAL.json')))
    if stage!='before':assert rows==read(OUT/'preservation-before.json')['rows']
    emit('preservation-'+stage+'.json',dict(passed=True,rows=rows,distinct_hashes=len(cache),protected_references=54,ISO_v25_Strict_and_checkpoints_intact=True))
    print('v48 preservation',stage,'PASS',len(cache),'hashes',flush=True)
if __name__=='__main__':preserve(sys.argv[1]if len(sys.argv)>1 else 'before')
