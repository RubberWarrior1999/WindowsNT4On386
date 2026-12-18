from v56_common import *

def main():
    s=(ROOT/'symbolic_preparewrite_r2_v56.py').read_text();old="""s=pending.pop()
        if z3.is_false""";new="""s=pending.pop()
        if s.pc in [0xf2def,0xf2e3c,0xf2e1b,0xf2dbb]:
            s.guard_outcome={0xf2def:0,0xf2e3c:1,0xf2e1b:2,0xf2dbb:3}[s.pc];finished.append(s);continue
        if z3.is_false"""
    assert old in s;s=s.replace(old,new);put(ROOT/'symbolic_preparewrite_guard_v56.py',s.encode())
    emit('PrepareWrite-guard/decoder-lineage.json',dict(parent_sha256=sha(ROOT/'symbolic_preparewrite_r2_v56.py'),
        addition='Explicit stop frontiers: validated writable, rejection, absent-page resolution, read-only resolution; no native MM call success assumptions'))

if __name__=='__main__':main()
