from v56_common import *

def main():
    source=(ROOT/'symbolic_scalar_worker_v56.py').read_text()
    source=source.replace("elif mnemonic in ['and','or','xor']:","elif mnemonic in ['and','or','xor','test']:")
    source=source.replace("'xor':lambda:a^b}[mnemonic]()","'xor':lambda:a^b,'test':lambda:a&b}[mnemonic]()")
    source=source.replace("s.write(args[0],value,md)\n        elif mnemonic in ['shr','shl']:","if mnemonic!='test':s.write(args[0],value,md)\n        elif mnemonic in ['shr','shl']:")
    source=source.replace("if z3.is_false(z3.simplify(s.condition)):continue", """if z3.is_false(z3.simplify(s.condition)):continue
        feasible=z3.Solver();feasible.set(timeout=10000);feasible.add(s.condition)
        answer=feasible.check()
        assert answer!=z3.unknown,('UNKNOWN path feasibility',hex(s.pc),feasible.reason_unknown())
        if answer==z3.unsat:continue""")
    source=source.replace("elif mnemonic=='pushfd':", """elif mnemonic=='cld':s.flags=s.flags&bv(~0x400)
        elif mnemonic=='rep stosd':
            count=z3.simplify(s.r['ecx']);assert z3.is_bv_value(count) and count.as_long()==32
            assert z3.is_false(z3.simplify((s.flags&bv(0x400))!=0))
            for _ in range(32):
                s.events.append(dict(pc=s.pc,kind='write',address=s.r['edi'],width=4))
                s.memory=store(s.memory,s.r['edi'],s.r['eax'],4);s.r['edi']=s.r['edi']+bv(4)
            s.r['ecx']=bv(0)
        elif mnemonic=='pushfd':""")
    source=source.replace("elif mnemonic=='jge':", """elif mnemonic in ['jb','jae','ja','js']:
            taken={'jb':lambda:s.bit('CF'),'jae':lambda:z3.Not(s.bit('CF')),
                'ja':lambda:z3.And(z3.Not(s.bit('CF')),z3.Not(s.bit('ZF'))),'js':lambda:s.bit('SF')}[mnemonic]()
            other=s.fork();other.condition=z3.And(other.condition,z3.Not(taken));other.pc=nxt;pending.append(other)
            s.condition=z3.And(s.condition,taken);nxt=args[0].imm
        elif mnemonic=='jge':""")
    source=source.replace("s.external_call_boundary=s.pc;s.external_call_target=args[0].imm;finished.append(s);continue", """if s.pc==0xf2c4d:
                assert args[0].imm==nxt;s.push(bv(image.actual_base+nxt));nxt=args[0].imm
            else:
                s.external_call_boundary=s.pc;s.external_call_target=args[0].imm;finished.append(s);continue""")
    assert "elif mnemonic=='rep stosd':"in source and 'UNKNOWN path feasibility'in source
    put(ROOT/'symbolic_preparewrite_r2_v56.py',source.encode())
    emit('PrepareWrite/decoder-lineage-r2.json',dict(parent='symbolic_scalar_worker_v56.py',parent_sha256=sha(ROOT/'symbolic_scalar_worker_v56.py'),
        additions=['CLD','bounded REP STOSD32','unsigned branches and JS','SAT-pruned paths with UNKNOWN fail-closed','one verified CALL-next for actual code-base acquisition'],
        native_MM_and_Raise_calls_not_summarized_as_success=True,prior_decoder_stopped_at_unsupported_TEST_and_retained=True))

if __name__=='__main__':main()
