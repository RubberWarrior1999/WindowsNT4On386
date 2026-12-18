"""Conservative, all-path dead-output proofs for XADD -> LOCK ADD.

Calls, returns, unknown indirect flow, cycles and partial-register writes are
not assumed to kill an output. A full unconditional definition must precede
every read of any alias of the source register on every reachable path.
"""
from capstone import CS_GRP_JUMP,CS_GRP_CALL,CS_GRP_RET
from capstone.x86_const import X86_OP_REG,X86_OP_IMM
import capstone.x86_const as xc
ALIASES={}
for root,aliases in {'eax':['eax','ax','al','ah'],'ebx':['ebx','bx','bl','bh'],
 'ecx':['ecx','cx','cl','ch'],'edx':['edx','dx','dl','dh'],'esi':['esi','si'],
 'edi':['edi','di'],'ebp':['ebp','bp'],'esp':['esp','sp']}.items():
    for reg in aliases:ALIASES[reg]=root
def proof(decoded,start,reg,limit=256):
    states={};kills=set();visited=set();failure=[]
    def walk(pc):
        if pc in states:
            if states[pc] is None:failure.append((pc,'cycle before full definition'));return False
            return states[pc]
        if pc not in decoded or len(visited)>=limit:failure.append((pc,'unknown flow or analysis limit'));return False
        states[pc]=None;visited.add(pc);i=decoded[pc]
        reads,writes=i.regs_access()
        readnames={ALIASES.get(i.reg_name(x),i.reg_name(x)) for x in reads}
        # XOR/SUB of the same full register is an unconditional zero definition,
        # despite the instruction decoder listing a syntactic input read.
        zero=(i.mnemonic in ['xor','sub'] and len(i.operands)==2 and all(x.type==X86_OP_REG and x.size==4 for x in i.operands)
              and i.operands[0].reg==i.operands[1].reg and i.reg_name(i.operands[0].reg)==reg)
        if reg in readnames and not zero:failure.append((pc,'output or partial alias read'));states[pc]=False;return False
        full=(zero or (i.mnemonic in ['mov','movzx','movsx','lea','pop'] and i.operands and i.operands[0].type==X86_OP_REG
              and i.operands[0].size==4 and i.reg_name(i.operands[0].reg)==reg))
        if full:kills.add(pc);states[pc]=True;return True
        if i.group(CS_GRP_RET) or i.group(CS_GRP_CALL) or i.mnemonic in ['int','int3','iret','iretd','sysenter']:
            failure.append((pc,'call/return/exception boundary'));states[pc]=False;return False
        if i.group(CS_GRP_JUMP):
            if not i.operands or i.operands[0].type!=X86_OP_IMM:
                failure.append((pc,'indirect branch'));states[pc]=False;return False
            target=i.operands[0].imm&0xffffffff
            nexts=[target] if i.mnemonic=='jmp' else [target,pc+i.size]
        else:nexts=[pc+i.size]
        result=all(walk(n) for n in nexts);states[pc]=result;return result
    safe=walk(start)
    return {'safe':safe,'source_register':reg,'start_rva':start,'visited_rvas':sorted(visited),
            'full_definitions':sorted(kills),'failure':failure[:1],
            'rule':'All paths reach a full unconditional definition before any source-alias read; no ABI assumptions.'}
def optimize(item,decoded):
    if item['op']!='xadd' or 'memory' not in item:return None
    following=item['rva']+item['size'];result=proof(decoded,following,item['source_register']);remove=[];flag_proof=None
    if not result['safe']:
        # NT4 emits INC/DEC of the returned old value even when that adjusted
        # result is discarded. Remove this register-only instruction only when
        # both its result AND every flag it changes are proved dead.
        i=decoded.get(following)
        if not (i and i.mnemonic in ['inc','dec'] and len(i.operands)==1 and i.operands[0].type==X86_OP_REG
                and i.operands[0].size==4 and i.reg_name(i.operands[0].reg)==item['source_register']):return None
        result=proof(decoded,following+i.size,item['source_register'])
        flag_proof=flags_dead(decoded,following+i.size)
        if not result['safe'] or not flag_proof['safe']:return None
        remove=[{'rva':following,'old_bytes':i.bytes.hex(),'new_bytes':'90'*i.size,'instruction':i.mnemonic+' '+i.op_str}]
    old=bytes.fromhex(item['bytes']);locked=old.startswith(b'\xf0')
    opcode=old[1:] if locked else old;assert opcode[:2]==b'\x0f\xc1'
    new=b'\xf0\x01'+opcode[2:];assert len(new)<=len(old)
    new=new.ljust(len(old),b'\x90')
    return {'rva':item['rva'],'old_bytes':old.hex(),'new_bytes':new.hex(),'relocation_shift':-1 if locked else 0,
            'source_register':item['source_register'],'proof':result,'removed_dead_instructions':remove,'flags_proof':flag_proof,
            'replacement':'lock add '+item['asm'].removeprefix('lock ').removeprefix('xadd '),
            'cpu_specific_dispatch_required':False}

def flags_dead(decoded,start,limit=256):
    """Prove INC/DEC's OF/SF/ZF/AF/PF are overwritten before being observed."""
    bits=['OF','SF','ZF','AF','PF'];tested=sum(getattr(xc,'X86_EFLAGS_TEST_'+b) for b in bits)
    all_tests=sum(getattr(xc,'X86_EFLAGS_TEST_'+b) for b in ['OF','SF','ZF','AF','PF','CF','DF','IF','TF','NT','RF'] if hasattr(xc,'X86_EFLAGS_TEST_'+b))
    defined={b:sum(getattr(xc,'X86_EFLAGS_'+kind+'_'+b,0) for kind in ['MODIFY','RESET','SET','UNDEFINED']) for b in bits}
    states={};visited=set();kills=set()
    def walk(pc,live):
        key=(pc,live)
        if key in states:return False if states[key] is None else states[key]
        if pc not in decoded or len(visited)>=limit:return False
        states[key]=None;visited.add(pc);i=decoded[pc];reads,_=i.regs_access()
        livebits=[b for n,b in enumerate(bits) if live&(1<<n)]
        if i.eflags&sum(getattr(xc,'X86_EFLAGS_TEST_'+b) for b in livebits):states[key]=False;return False
        if any(i.reg_name(x)=='eflags' for x in reads) and not i.eflags&all_tests:
            states[key]=False;return False
        # Variable shifts and conditional writes are not unconditional kills.
        if i.mnemonic in ['add','sub','cmp','test','and','or','xor','neg','adc','sbb']:
            for n,b in enumerate(bits):
                if i.eflags&defined[b]:live&=~(1<<n)
            if not live:kills.add(pc);states[key]=True;return True
        if i.group(CS_GRP_RET) or i.group(CS_GRP_CALL) or i.mnemonic in ['int','int3','iret','iretd']:states[key]=False;return False
        if i.group(CS_GRP_JUMP):
            if i.operands[0].type!=X86_OP_IMM:states[key]=False;return False
            target=i.operands[0].imm&0xffffffff;nexts=[target] if i.mnemonic=='jmp' else [target,pc+i.size]
        else:nexts=[pc+i.size]
        result=all(walk(n,live) for n in nexts);states[key]=result;return result
    safe=walk(start,31)
    return {'safe':safe,'start_rva':start,'changed_flags':bits,'visited_rvas':sorted(visited),'full_definitions':sorted(kills)}
