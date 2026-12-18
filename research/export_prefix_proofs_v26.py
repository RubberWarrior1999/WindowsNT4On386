"""Export reproducible SMT-LIB obligations; an UNSAT query is not admission."""
from prefix_model_v26 import *
import hashlib
DEST=ROOT/'prefix-v26/smt';DEST.mkdir(exist_ok=True)
def obligation(old,new,mode=32):
 a,b=execute(old,mode),execute(new,mode);assert [x[0] for x in a['states']]==[x[0] for x in b['states']];terms=[]
 for x,y in zip(a['states'],b['states']):
  assert x[3]==y[3];terms.extend(x[1][r]!=y[1][r] for r in GPRS);terms.extend(x[2][f]!=y[2][f] for f in FLAGS if f not in x[3])
 assert len(a['events'])==len(b['events'])
 for x,y in zip(a['events'],b['events']):
  assert all(x[k]==y[k] for k in ['kind','instruction','width','segment','atomic']);terms.extend([x['address']!=y['address'],x['value']!=y['value']])
 s=z.Solver();s.add(z.Or(*terms));return s.to_smt2()
def main():
 rows=[];files=set()
 for folder,prefix in [('priority','66'),('address67','67')]:
  for path in (ROOT/'prefix-v26'/folder).glob('*.json'):
   if path.name=='inventory.json':continue
   data=json.loads(path.read_text())
   for r in data.get('candidates',[]):
    if not r.get('proof',{}).get('proved'):continue
    context=r.get('context','');old=bytes.fromhex(context+r['original']);new=bytes.fromhex(context+r['replacement']);key=hashlib.sha256(old+b'\0'+new).hexdigest();file=DEST/(key+'.smt2')
    if key not in files:file.write_text('; Expected UNSAT; all initial GPRs/defined flags arbitrary.\n; Supported predecessor instructions establish the precondition.\n'+obligation(old,new));files.add(key)
    rows.append(dict(prefix=prefix,module=data['module'],rva=r['rva'],context_rva=r['context_rva'],file=file.name,expected='unsat',release_approved=False))
 for r in json.loads((ROOT/'prefix-v26/lea-modular/synthetic.json').read_text())['alternatives']:
  old,new=bytes.fromhex(r['old']),bytes.fromhex(r['new']);key=hashlib.sha256(old+b'\0'+new).hexdigest();file=DEST/(key+'.smt2')
  if key not in files:file.write_text('; Expected UNSAT; no high-half assumptions. LEA low16 modular law.\n'+obligation(old,new));files.add(key)
  rows.append(dict(prefix='67-LEA16-modular',old=r['old'],new=r['new'],file=file.name,expected='unsat',release_approved=False))
 (DEST/'index.json').write_text(json.dumps(dict(queries=len(rows),unique_queries=len(files),solver=z.get_version_string(),obligations=rows,limits='SMT-LIB certificates are reproducible queries, not independently checked proof objects. Memory symbols model every read independently; faults and segment descriptors remain separate validation gates.'),indent=2)+'\n');print('Exported SMT queries',len(rows),len(files),flush=True)
if __name__=='__main__':main()
