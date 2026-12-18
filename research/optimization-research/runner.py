"""Serial diskless owner. Exclusive lock and no replays. Launch only new templates."""
from astra import *
import psutil,contextlib
from vm_preflight_v59 import inventory
from bank import profiles
import RF_matrix_v45 as runtime
EXE=ROOT/'performance-v50/observer-r1/86Box.exe'
def idle():
    active,missing=inventory()
    if active:raise RuntimeError(('occupied',active))
    return dict(active=active,unresolved=missing)
def one(dest):
    guard('preflight-'+str(dest),250,True);budget(65000000)
    assert sha(EXE)==read(S/'protocol.json')['exe']
    pl=read(dest/'plan.json')
    assert pl['profile']==list(profiles[pl['cpu']])
    tpl=dest/'template'
    assert sha(tpl/pl['bios'])==pl['rom_sha'] and sha(tpl/'86box.cfg')==pl['cfg_sha'] and sha(dest/'boundaries.txt')==pl['targets']
    assert not any(p.suffix.lower() in ('.img','.vhd','.iso','.hdd','.qcow2')for p in tpl.rglob('*'))
    assert 'hdc_1 = none' in (tpl/'86box.cfg').read_text()
    f=dest/'r1';assert not f.exists()
    first=idle()
    fd=os.open(LOCK,os.O_CREAT|os.O_EXCL|os.O_WRONLY);os.write(fd,str(os.getpid()).encode());os.close(fd)
    old=sys.argv[:]
    try:
        vm=f/'vm';shutil.copytree(tpl,vm);(f/'reports').mkdir()
        for k in list(os.environ):
            if k.startswith('NT4_'):os.environ.pop(k)
        os.environ['NT4_V49_TARGETS']=str(dest/'boundaries.txt')
        os.environ['NT4_V49_TRACE']=str(f/'boundaries.jsonl')
        launch=runtime.setup(EXE,f,vm)
        def summary(data):
            marker,count=struct.unpack_from('<2I',data,0x80000)
            return dict(marker=hex(marker),records_completed=count,reset_EDX=hex(struct.unpack_from('<I',data,0x80038)[0]),
                fixture_header=list(struct.unpack_from('<6I',data,0x80068)),processes=[],bugcheck=['0x0'],
                control_words=list(struct.unpack_from('<28I',data,0x80040)),
                rows=[list(struct.unpack_from('<16I',data,0x81000+i*64))for i in range(min(count,pl['expected_records']))])
        sys.argv=[sys.argv[0],'rom','150']
        guard('start-'+pl['cpu'],220,True)
        emit((f/'preflight.json').relative_to(D),dict(time=utcnow(),pid=os.getpid(),first=first,second=idle(),exe=sha(EXE),plan=sha(dest/'plan.json')))
        with (f/'console.txt').open('x',encoding='utf8')as log,contextlib.redirect_stdout(log):
            launch(vm_dir=vm,summary_fn=summary,first_capture_seconds=10,stop_when=lambda r:r['marker']in ['0x57f1d00d','0x57f1bad0'],cpu_label='ASTRA-'+dest.parent.name+'-'+pl['cpu'])
        r=read(f/'reports/rom/result.json')
        emit((f/'closed.json').relative_to(D),dict(time=utcnow(),marker=r['marker'],records=r['records_completed'],expected=pl['expected_records'],result=sha(f/'reports/rom/result.json'),cpu=r['effective_cpu_model']))
        print(utcnow(),r['marker'],r['records_completed'],flush=True)
        assert r['marker']=='0x57f1d00d' and r['records_completed']==pl['expected_records']
    finally:
        sys.argv=old
        assert LOCK.read_text()==str(os.getpid());LOCK.unlink()
def main(campaign,names):
    assert campaign.isidentifier() and names and set(names)<=set(profiles)
    status=campaign+'-coordinator.json'
    for p in D.glob('*-coordinator.json'):assert read(p)['status'] in ('COMPLETE','REVIEW')
    assert not (D/status).exists() and not LOCK.exists()
    birth=psutil.Process().create_time()
    def setstate(state,cpu='',info=''):
        mutable(status,dict(status=state,pid=os.getpid(),birth=birth,time=utcnow(),cpu=cpu,detail=info,scope=names))
    setstate('PREFLIGHT')
    try:
        for cpu in names:
            idle();setstate('RUNNING',cpu);one(D/campaign/cpu)
        setstate('COMPLETE')
    except BaseException as e:
        setstate('REVIEW',cpu,repr(e));raise
if __name__=='__main__':main(sys.argv[1],sys.argv[2:])
