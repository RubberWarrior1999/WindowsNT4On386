from v56_common import *
s=(ROOT/'symbolic_ntdll_v56.py').read_text()
s=s.replace('X86_OP_IMM,X86_OP_MEM,X86_OP_REG','X86_OP_IMM,X86_OP_MEM,X86_OP_REG,X86_REG_FS')
s=s.replace('mem=op.mem;assert not mem.segment',"mem=op.mem;assert not mem.segment or mem.segment==X86_REG_FS")
s=s.replace('result=bv(mem.disp)\n        if mem.base:',"result=bv(mem.disp)+(self.fs_base if mem.segment==X86_REG_FS else bv(0))\n        if mem.base:")
s=s.replace('s=pending.pop();assert s.steps<max_steps',"s=pending.pop()\n        if z3.is_false(z3.simplify(s.condition)):continue\n        assert s.steps<max_steps")
put(ROOT/'symbolic_ntdll_tls_v56.py',s.encode())
print('Versioned TLS decoder: FS base explicit; only provably-false branches pruned; old decoder unchanged')
