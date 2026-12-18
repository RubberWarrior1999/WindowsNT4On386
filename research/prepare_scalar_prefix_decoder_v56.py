from v56_common import *

def main():
    source=(ROOT/'symbolic_preparewrite_r2_v56.py').read_text()
    source=source.replace("if s.pc==0xf2c4d:\n                assert args[0].imm==nxt;", "if args[0].type==X86_OP_IMM and args[0].imm==nxt:\n                ")
    assert "if s.pc==0xf2c4d:"not in source
    put(ROOT/'symbolic_scalar_prefix_v56.py',source.encode())
    emit('scalar-composition/decoder-lineage.json',dict(parent='symbolic_preparewrite_r2_v56.py',parent_sha256=sha(ROOT/'symbolic_preparewrite_r2_v56.py'),
        change='Any decoded CALL-next obtains actual image base; other calls remain explicit terminal boundaries',no_native_calls_stubbed=True))

if __name__=='__main__':main()
