"""Changed XADD output bits must die before reads OR synchronous faults."""
from arithmetic_v23 import *
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
PARTS={r:(r,0xffffffff) for r in ['eax','ebx','ecx','edx','esi','edi','ebp','esp']}
for r in list(PARTS):PARTS[r[1:]]=(r,0xffff)
for r in ['eax','ebx','ecx','edx']:
    PARTS[r[1]+'l']=(r,0xff);PARTS[r[1]+'h']=(r,0xff00)


def proof(d,start,register,limit=256):
    root,mask=PARTS[register];memo={};visited=set();fail=[];kills=[]
    def walk(pc,remaining):
        key=(pc,remaining)
        if key in memo:return memo[key] is True
        if pc not in d or len(visited)>=limit:fail.append((pc,'unresolved flow or limit'));return False
        memo[key]=None;visited.add(pc);i=d[pc]
        if pc>>12!=(start-1)>>12 or (pc+i.size-1)>>12!=(start-1)>>12:fail.append((pc,'instruction fetch may expose changed register'));return False
        safe=i.mnemonic in ['mov','movzx','movsx','lea','add','sub','adc','sbb','cmp','test','and','or','xor','inc','dec','neg','not','shl','sal','shr','sar','rol','ror','rcl','rcr','xchg','imul','mul','bsf','bsr','bt','bts','btr','btc','clc','stc','cmc','cld','std','sahf','lahf','nop'] or i.group(CS_GRP_JUMP) or i.mnemonic.startswith('set')
        if i.mnemonic=='mov' and any(o.type==X86_OP_REG and i.reg_name(o.reg) not in PARTS for o in i.operands):safe=False
        if not safe or i.mnemonic!='lea' and any(x.type==X86_OP_MEM for x in i.operands):fail.append((pc,'possible fault before output bits die'));return False
        reads,writes=i.regs_access();readmask=0
        for r in reads:
            name=i.reg_name(r)
            if name in PARTS and PARTS[name][0]==root:readmask|=PARTS[name][1]
        zero=i.mnemonic in ['xor','sub'] and len(i.operands)==2 and all(o.type==X86_OP_REG for o in i.operands) and i.operands[0].reg==i.operands[1].reg
        forced=0
        if zero:
            name=i.reg_name(i.operands[0].reg)
            if name in PARTS and PARTS[name][0]==root:forced=PARTS[name][1]
        if i.mnemonic in ['and','or'] and len(i.operands)==2 and i.operands[0].type==X86_OP_REG and i.operands[1].type==X86_OP_IMM:
            name=i.reg_name(i.operands[0].reg)
            if name in PARTS and PARTS[name][0]==root:
                width=i.operands[0].size*8;imm=i.operands[1].imm&((1<<width)-1);shift=8 if name.endswith('h') else 0
                forced=((~imm if i.mnemonic=='and' else imm)&((1<<width)-1))<<shift
        if readmask&remaining&~forced:fail.append((pc,'changed full/partial alias read'));return False
        defined=forced
        if i.mnemonic in ['mov','movzx','movsx','lea'] and i.operands and i.operands[0].type==X86_OP_REG:
            name=i.reg_name(i.operands[0].reg)
            if name in PARTS and PARTS[name][0]==root:defined|=PARTS[name][1]
        remaining&=~defined
        if not remaining:kills.append(pc);memo[key]=True;return True
        edges=nexts(i);ok=bool(edges) and all(walk(n,remaining) for n in edges);memo[key]=ok;return ok
    result=walk(start,mask)
    return dict(safe=result,register=register,root=root,changed_mask=hex(mask),visited_rvas=sorted(visited),kills=sorted(set(kills)),failure=fail[:2],fault_context_preserved=True)


def tests():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    def check(code,reg):
        data=core.assemble(code,0x1100);d={i.address:i for i in md.disasm(data,0x1100)};return proof(d,0x1100,reg)['safe']
    assert check('mov al,1; ret;','al')
    assert check('mov ah,1; ret;','ah')
    assert check('mov eax,1; ret;','ah')
    assert check('movzx eax,ah; ret;','al')
    assert check('and eax,0xffffff00; ret;','al')
    assert check('or eax,0xff00; ret;','ah')
    assert not check('mov ah,1; ret;','al')
    assert not check('movzx eax,al; ret;','al')
    assert not check('mov eax,[ecx]; ret;','eax')
    assert not check('push ecx; mov al,1; ret;','al')
    assert not check('lea eax,[eax+1]; ret;','al')
    assert not check('mov ebx,eax; mov al,1; ret;','al')
    return 12


if __name__=='__main__':print(tests())
