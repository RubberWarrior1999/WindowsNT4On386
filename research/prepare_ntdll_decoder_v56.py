from v56_common import *
s=(ROOT/'symbolic_native_v55.py').read_text().replace('from v55_common import *','from v56_common import *')
s=s.replace('mnemonic=op.mnemonic;args=op.operands;nxt=s.pc+op.size',"mnemonic=op.mnemonic.removeprefix('lock ');args=op.operands;nxt=s.pc+op.size")
s=s.replace("elif mnemonic=='jmp':assert args[0].type==X86_OP_IMM;nxt=args[0].imm",'''elif mnemonic=='jge':
            taken=s.bit('SF')==s.bit('OF')
            other=s.fork();other.condition=z3.And(other.condition,z3.Not(taken));other.pc=nxt;pending.append(other)
            s.condition=z3.And(s.condition,taken);nxt=args[0].imm
        elif mnemonic=='call':
            s.external_call_boundary=s.pc;s.external_call_target=args[0].imm;finished.append(s);continue
        elif mnemonic=='jmp':assert args[0].type==X86_OP_IMM;nxt=args[0].imm''')
put(ROOT/'symbolic_ntdll_v56.py',s.encode())
print('NTDLL decoder: LOCK retained in source records, normal semantics only; external CALL boundaries never stubbed as success')
