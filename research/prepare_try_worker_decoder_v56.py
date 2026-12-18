from v56_common import *

def main():
    source=(ROOT/'symbolic_scalar_worker_v56.py').read_text()
    old="""s=pending.pop()
        if z3.is_false"""
    new="""s=pending.pop()
        if s.pc==0x3f844:
            s.continuation_pc=s.pc;finished.append(s);continue
        if z3.is_false"""
    assert old in source;source=source.replace(old,new)
    put(ROOT/'symbolic_try_worker_v56.py',source.encode())
    emit('NTDLL-Try/worker-decoder-lineage.json',dict(parent='symbolic_scalar_worker_v56.py',parent_sha256=sha(ROOT/'symbolic_scalar_worker_v56.py'),
        addition='Stop at actual common trap-return continuation3F844; do not model IRET as an ordinary RET or assume its effects'))

if __name__=='__main__':main()
