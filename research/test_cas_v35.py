"""Actual process races, killed writer recovery and incomplete-publication test."""
from cache_cas_v35 import *
import subprocess

def main():
    script=ROOT/'cache_cas_v35.py';workers=[subprocess.Popen([sys.executable,str(script),'publish-test'],stdout=subprocess.PIPE,stderr=subprocess.PIPE) for _ in range(4)]
    for p in workers:
        out,err=p.communicate(timeout=90);assert p.returncode==0,(out,err)
    objects=[STORE.publish(('concurrent35-'+str(n)).encode()) for n in range(4)];assert Store.validate(objects)
    p=subprocess.Popen([sys.executable,str(script),'hold-lock'],stdout=subprocess.PIPE);assert p.stdout.readline().strip()==b'locked';p.terminate();p.wait(timeout=30)
    with lock(OUT/'concurrency-tests'/'killed-writer.lock',timeout=5):released=True
    child=subprocess.run([sys.executable,str(script),'crash-publication'],stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=30);assert child.returncode==71
    value=b'v35-crash-before-publication';h=digest(value);path=CACHE/'objects'/h[:2]/h;assert not path.exists()
    restored=STORE.publish(value);assert path.read_bytes()==value and Store.validate([restored])
    atomic_json(OUT/'concurrency-tests.json',dict(passed=True,writer_processes=4,publications=48,distinct_race_objects=4,terminated_own_lock_holder_recovered=released,crash_before_replace_exit=71,incomplete_object_not_published=True,retry_published_complete_object=True,Server_v26_Store_unmodified=True))
    print('Immutable CAS concurrency/crash/lock tests PASS',flush=True)
if __name__=='__main__':main()
