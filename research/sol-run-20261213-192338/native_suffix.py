"""New diskless owner for Sol. Never imports old coordinators."""
from session import *
import psutil,struct,contextlib,shutil
from v59_common import LOCK,budget,utcnow
from vm_preflight_v59 import inventory
import RF_matrix_v45 as runtime
A=ROOT/'astra-nt4-20261213'
EXE=ROOT/'performance-v50/observer-r1/86Box.exe'
def idle():
 active,unknown=inventory()
 if active or unknown or LOCK.exists():raise RuntimeError(('busy or unresolved',active,unknown,LOCK.exists()))
 return active
def run(bank):
 guard(250,True);budget(100000000,True)
 src=D/bank;dst=D/bank
 pl=read(src/'plan.json')
 assert sha(EXE)==read(ROOT/'session-30min-20261212/protocol.json')['exe']
 attempt=sys.argv[2] if len(sys.argv)>2 else 'r1'
 assert attempt in ('r1','r2') and not (dst/attempt).exists()
 idle()
 tpl=src/'template'
 assert sha(tpl/pl['bios'])==pl['rom_sha'] and sha(tpl/'86box.cfg')==pl['cfg_sha']
 assert sha(src/'payload.bin')==pl['payload_sha'] and sha(src/'boundaries.txt')==pl['targets']
 assert not any(p.suffix.lower()in ('.img','.hdd','.vhd','.qcow2','.iso')for p in tpl.rglob('*'))
 assert 'hdc_1 = none'in (tpl/'86box.cfg').read_text()
 D.mkdir(exist_ok=True);f=dst/attempt
 fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY)
 os.write(fd,str(os.getpid()).encode());os.close(fd)
 try:
  active,unknown=inventory();assert not active and not unknown
  vm=f/'vm';shutil.copytree(tpl,vm);(f/'reports').mkdir()
  for k in list(os.environ):
   if k.startswith('NT4_'):os.environ.pop(k)
  os.environ['NT4_V49_TARGETS']=str(src/'boundaries.txt')
  os.environ['NT4_V49_TRACE']=str(f/'boundaries.jsonl')
  launch=runtime.setup(EXE,f,vm)
  def summary(data):
   marker,count=struct.unpack_from('<2I',data,0x80000)
   return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80008)[0]),fixture_header=list(struct.unpack_from('<6I',data,0x80068)),processes=[],bugcheck=['0x0'],control_words=list(struct.unpack_from('<28I',data,0x80040)),rows=[list(struct.unpack_from('<16I',data,0x81000+i*64))for i in range(min(count,pl['expected_records']))])
  write((f/'preflight.json').relative_to(D),dict(time=now().isoformat(),pid=os.getpid(),plan=sha(src/'plan.json'),exe=sha(EXE),source=str(src)))
  sys.argv=[sys.argv[0],'rom','150']
  guard(220,True)
  with (f/'console.txt').open('x',encoding='utf8') as log,contextlib.redirect_stdout(log):
   launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']in ['0x57f1d00d','0x57f1bad0'],cpu_label='SOL-'+bank)
  r=read(f/'reports/rom/result.json')
  if not r.get('started',True):raise RuntimeError(('emulator did not start',r))
  write((f/'closed.json').relative_to(D),dict(time=now().isoformat(),result=sha(f/'reports/rom/result.json'),records=r['records_completed'],marker=r['marker']))
  assert r['marker']=='0x57f1d00d' and r['records_completed']==pl['expected_records']
  print(bank,r['marker'],r['records_completed'])
 finally:
  assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
if __name__=='__main__':
 try:run(sys.argv[1])
 except Exception as e:
  write('native-attempt-'+now().strftime('%H%M%S')+'.json',dict(error=repr(e),time=now().isoformat()));raise

