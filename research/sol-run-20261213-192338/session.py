from pathlib import Path
import sys,json,hashlib,datetime,shutil,os
D=Path(__file__).resolve().parent
ROOT=D.parent
sys.path.insert(0,str(ROOT))
START=datetime.datetime.fromisoformat('2026-12-13T19:23:38+00:00')
END=START+datetime.timedelta(minutes=420)
CLOSE=END-datetime.timedelta(minutes=30)
NATIVE=CLOSE-datetime.timedelta(minutes=10)
def now():return datetime.datetime.now(datetime.timezone.utc)
def sha(p):
 with Path(p).open('rb') as f:return hashlib.file_digest(f,'sha256').hexdigest()
def read(p):return json.loads(Path(p).read_text(encoding='utf8'))
def write(name,data):
 p=D/name;p.parent.mkdir(parents=True,exist_ok=True)
 assert not p.exists(),p
 p.write_text(json.dumps(data,ensure_ascii=False,indent=2)+'\n',encoding='utf8')
def guard(seconds=30,native=False):
 assert now()+datetime.timedelta(seconds=seconds)<CLOSE and (not native or now()<NATIVE),now()
def append(p,tag,text):
 b=Path(p).read_bytes()
 if tag.encode() not in b:
  with Path(p).open('ab')as f:f.write(('\n\n'+tag+'\n'+text+'\n').encode())
def checkpoint(tag,text):
 files={p.relative_to(D).as_posix():sha(p)for p in D.rglob('*')if p.is_file() and 'checkpoints' not in p.parts}
 write('checkpoints/'+tag+'.json',dict(time=now().isoformat(),files=files,summary=text))
 assert all(sha(D/k)==v for k,v in files.items())
 append(ROOT/'CURRENT-STATE.md','SOL420-'+tag, text+'\n'+str(D/'checkpoints'/ (tag+'.json')))
if __name__=='__main__':
 guard()
 for f in ['CURRENT-STATE.md','INTERRUPTIONS.md','AGENTS.md']:
  p=D/'parent'/f;p.parent.mkdir(exist_ok=True);p.write_bytes((ROOT/f).read_bytes())
 zone=datetime.timezone(datetime.timedelta(hours=-4))
 write('session.json',dict(start=START.isoformat(),cutoff=CLOSE.isoformat(),deadline=END.isoformat(),native_latest=NATIVE.isoformat(),caracas={k:v.astimezone(zone).isoformat()for k,v in [('start',START),('cutoff',CLOSE),('deadline',END)]},authorization='User explicit seven hours. Private experimental engineering only. One owner VM. No production.',prior_2395_verified=True,prior_121_verified=True,controls=220,timed=4128,favorable=108,inconclusive=4))
 write('queue.json',dict(status='active',order=['W1','W2','W3','X1','U1','I1','M1','C1','P1'],current='W1',cutoff=CLOSE.isoformat(),deadline=END.isoformat()))
 checkpoint('start','Sol 420 inicia 19:23:38 UTC 13dic2026, 15:23:38 Caracas. Corte 01:53:38 UTC 14dic, 21:53:38 Caracas 13dic. Fin 02:23:38 UTC 14dic,22:23:38 Caracas 13dic. Relevo completo verificado. W1 primero.')
 print(read(D/'session.json'))

