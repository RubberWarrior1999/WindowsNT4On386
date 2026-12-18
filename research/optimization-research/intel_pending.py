"""Bounded resource-aware continuation for previously unstarted profiles only."""
from intel_runner import *
import time
def pending(tag,bank,names,limit):
    guard(tag,260,True)
    assert tag.isidentifier() and bank.isidentifier() and all(n in profiles for n in names)
    for status in D.glob('*-coordinator.json'):assert read(status)['status']in('COMPLETE','REVIEW','DEFERRED')
    p=D/(tag+'-coordinator.json')
    assert not p.exists()
    for name in names:assert not (D/bank/name/'r1').exists()
    birth=psutil.Process().create_time();start=time.monotonic()
    def mark(state,detail=''):
        mutable(p.name,dict(status=state,pid=os.getpid(),birth=birth,time=utcnow(),pending=names,detail=detail))
    mark('PREFLIGHT')
    try:
        for cpu in names:
            while True:
                if time.monotonic()-start>limit or datetime.now(timezone.utc)>=LAST:
                    mark('DEFERRED','resource window ended');return
                active,unknown=inventory()
                if not active and not LOCK.exists():break
                mark('BUSY',dict(active=active,lock=LOCK.exists(),next=cpu));time.sleep(25)
            mark('RUNNING',cpu);one(D/bank/cpu);time.sleep(3)
        mark('COMPLETE')
    except BaseException as e:
        mark('REVIEW',repr(e));raise
if __name__=='__main__':pending(sys.argv[1],sys.argv[2],sys.argv[3:],420)
