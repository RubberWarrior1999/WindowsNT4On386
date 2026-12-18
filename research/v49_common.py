from v48_common import ROOT,REF,Path,read,sha,put,pe,json,os,sys,struct
import hashlib
OUT=ROOT/'performance-v49';PREV=ROOT/'performance-v48'
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode('utf-8'))
def preserve(stage):
    rows={}
    for r in read(PREV/'preservation-after.json')['rows']:rows[str(Path(r['path']).resolve())]=r['sha256']
    for r in read(PREV/'EVIDENCE-SEAL.json')['artifacts']:rows[str((ROOT/r['path']).resolve())]=r['sha256']
    rows[str(PREV/'EVIDENCE-SEAL.json')]=sha(PREV/'EVIDENCE-SEAL.json')
    for path,digest in rows.items():assert sha(path)==digest,path
    result=dict(passed=True,distinct_hashes=len(rows),v48_473_hashes_preserved=True,rows=[dict(path=p,sha256=h)for p,h in sorted(rows.items())])
    if stage!='before':assert result==read(OUT/'preservation-before.json')
    emit('preservation-'+stage+'.json',result);print('v49 preservation',stage,'PASS',len(rows),flush=True)
if __name__=='__main__':preserve(sys.argv[1]if len(sys.argv)>1 else'before')
