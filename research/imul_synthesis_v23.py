"""Bounded constant-multiply superoptimizer. Coverage != global optimality.

Generate from actual constants, factor chains, affine LEAs and signed binary
Horner chains. Assemble every proposal with real operand/address sizes. A
proposal is never patch permission: flags/CFG/relocations/liveness are separate.
"""
from arithmetic_v23 import *
from functools import lru_cache
EX=OUT/'exhaustive'
FULL={'ax':'eax','bx':'ebx','cx':'ecx','dx':'edx','si':'esi','di':'edi','bp':'ebp','sp':'esp'}


def cycles(n):
    # Intel's early-out rule; negative multiplier latency conservatively ranged
    # pending exact sign/operand form (the destination input is NOT always m).
    if n<0:return [9,38]
    return [max((n-1).bit_length(),3)+6]*2 if n else [9,9]


@lru_cache(100000)
def chains(n,depth,available):
    """Abstract expressions: R starts as X; S optionally keeps original X.

    Depth <= 5, coefficients as signed integers (no wraparound search). Keep
    up to 24 shortest/cycle Pareto-style representatives at each inverse node.
    """
    if depth<0:return ()
    if n==1:return ((),)
    if n==0:return ((('zero',0),),) if depth else ()
    if n==-1:return ((('neg',0),),) if depth else ()
    if depth==0:return ()
    candidates=[]
    def extend(prev,suffix):
        if len(suffix)>depth or abs(prev)>=abs(n):return
        for p in chains(prev,depth-len(suffix),available):candidates.append(p+tuple(suffix))
    if n<0:extend(-n,[('neg',0)]) # handled below explicitly: abs equality.
    if n<0:
        for p in chains(-n,depth-1,available):candidates.append(p+(('neg',0),))
    for factor in [2,3,5,9]:
        if n%factor==0:extend(n//factor,[('mul',factor)])
    for k in range(1,32):
        scale=1<<k
        if n%scale==0:extend(n//scale,[('shift',k)])
    if available:
        for scale in [1,2,4,8]:
            if (n-1)%scale==0:extend((n-1)//scale,[('scaled_plus_original',scale)])
            extend(n-scale,[('plus_scaled_original',scale)])
        extend(n+1,[('sub_original',0)])
        # Signed binary windows, including ...1111 -> shift then subtract X.
        for k in range(1,min(31,abs(n).bit_length())+1):
            scale=1<<k
            for digit in [-1,1]:
                if (n-digit)%scale==0:extend((n-digit)//scale,[('shift',k),('add_original' if digit==1 else 'sub_original',0)])
    def score(p):return (len(p),sum(3 if op=='shift' else 2 for op,arg in p),p)
    return tuple(sorted(set(candidates),key=score)[:24])


def emit(recipe,dest,source,original):
    full=FULL.get(dest,dest);origfull=FULL.get(original,original) if original else None;lines=[]
    for op,n in recipe:
        if op=='zero':lines.append(f'xor {dest},{dest}')
        elif op=='neg':lines.append(f'neg {dest}')
        elif op=='mul':
            if n==2:lines.append(f'add {dest},{dest}')
            else:lines.append(f'lea {dest},[{full}+{full}*{n-1}]')
        elif op=='shift':lines.append(f'shl {dest},{n}')
        elif op=='scaled_plus_original':lines.append(f'lea {dest},[{origfull}+{full}*{n}]')
        elif op=='plus_scaled_original':lines.append(f'lea {dest},[{origfull}+{full}]' if origfull=='esp' and n==1 else f'lea {dest},[{full}+{origfull}*{n}]')
        elif op=='sub_original':lines.append(f'sub {dest},{original}')
        elif op=='add_original':lines.append(f'add {dest},{original}')
    return lines


@lru_cache(8192)
def alternatives(n,dest,source,width,limit=5,scratch=None):
    if dest in ['esp','sp'] or width not in [16,32]:return []
    destfull=FULL.get(dest,dest);sourcefull=FULL.get(source,source);result=[];md=Cs(CS_ARCH_X86,CS_MODE_32)
    setups=[]
    # Source remains available automatically when destination differs.
    setups.append(([] if dest==source else [f'mov {dest},{source}'],source if dest!=source else None,None))
    if scratch and scratch not in [destfull,sourcefull,'esp']:
        temp=next((k for k,v in FULL.items() if v==scratch),scratch) if width==16 else scratch
        setups.append(([f'mov {temp},{source}']+([] if dest==source else [f'mov {dest},{source}']),temp,scratch))
    for setup,original,used in setups:
        for recipe in chains(n,limit-len(setup),bool(original)):
            if original in ['esp','sp'] and any(op=='plus_scaled_original' and arg!=1 for op,arg in recipe):continue
            lines=setup+emit(recipe,dest,source,original)
            if not lines:continue
            try:b=core.assemble('; '.join(lines),0x1000)
            except Exception:continue
            ins=list(md.disasm(b,0x1000));latency=sum(3 if i.mnemonic in ['shl','sal'] else 2 for i in ins)
            result.append(dict(asm='; '.join(lines),bytes=b.hex(),size=len(b),cycles=latency,instructions=len(ins),scratch=used,method='inverse factor/affine/signed-binary search'))
            # Equivalent encodings can make a useful chain exactly size-neutral:
            # LEA x2 instead of shorter ADD; explicit imm8 SHL-by-1 instead of D1.
            doubles=[j for j,line in enumerate(lines) if line==f'add {dest},{dest}']
            shifts=[j for j,line in enumerate(lines) if line==f'shl {dest},1']
            for leacount in range(len(doubles)+1):
                for shiftcount in range(len(shifts)+1):
                    if not leacount and not shiftcount:continue
                    variant=list(lines)
                    for j in doubles[:leacount]:variant[j]=f'lea {dest},[{destfull}+{destfull}]'
                    for j in shifts[:shiftcount]:
                        regnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(destfull)
                        variant[j]=('.byte 0x66; ' if width==16 else '')+f'.byte 0xc1,{0xe0+regnum},1'
                    vb=core.assemble('; '.join(variant),0x1000)
                    result.append(dict(asm='; '.join(variant),bytes=vb.hex(),size=len(vb),cycles=latency,instructions=len(ins),scratch=used,method='equivalent useful instruction encoding, no NOP padding'))
            for j,line in enumerate(lines):
                if line==f'mov {dest},{source}' and dest!=source:
                    dstnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(destfull);srcnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(sourcefull)
                    raw=(b'\x66' if width==16 else b'')+(bytes([0x8d,(dstnum<<3)|4,0x24]) if sourcefull=='esp' else bytes([0x8d,0x40|(dstnum<<3)|srcnum,0]))
                    variant=list(lines);variant[j]='.byte '+','.join(str(x) for x in raw)
                    vb=core.assemble('; '.join(variant),0x1000)
                    result.append(dict(asm='; '.join(variant),bytes=vb.hex(),size=len(vb),cycles=latency,instructions=len(ins),scratch=used,method='LEA register copy with exact useful encoding'))
                if line!=f'neg {dest}':continue
                variant=list(lines);variant[j]=f'not {dest}; inc {dest}'
                vb=core.assemble('; '.join(variant),0x1000)
                result.append(dict(asm='; '.join(variant),bytes=vb.hex(),size=len(vb),cycles=latency+2,instructions=len(ins)+1,scratch=used,method='NEG implemented by NOT/INC without padding'))
            # Same-size single LEA is preferable to 2-byte ADD + padding.
            if len(recipe)==1 and recipe[0]==('mul',2) and not setup:
                lines=[f'lea {dest},[{sourcefull}+{sourcefull}]'];b=core.assemble(lines[0],0x1000)
                result.append(dict(asm=lines[0],bytes=b.hex(),size=len(b),cycles=2,instructions=1,scratch=None,method='single LEA for x2'))
    # Direct LEA can use a separate source without a redundant MOV.
    if n in [2,3,5,9] and sourcefull!='esp':
        mem=f'{sourcefull}+{sourcefull}' if n==2 else f'{sourcefull}+{sourcefull}*{n-1}'
        asm=f'lea {dest},[{mem}]'
        try:
            b=core.assemble(asm,0x1000);result.append(dict(asm=asm,bytes=b.hex(),size=len(b),cycles=2,instructions=1,scratch=None,method='single LEA'))
        except Exception:pass
    if n in [0,1,-1]:
        asm=f'mov {dest},{n}' if n in [0,1] else None
        # x1 is MOV source, not MOV immediate 1.
        if n==1:asm=f'mov {dest},{source}'
        if n==-1 and dest==source:asm=f'neg {dest}'
        if asm:
            b=core.assemble(asm,0x1000);result.append(dict(asm=asm,bytes=b.hex(),size=len(b),cycles=2,instructions=1,scratch=None,method='identity/zero/sign'))
    unique={x['bytes']:x for x in result}
    if dest==source and n in [0,1,-1]:
        asm={0:f'and {dest},0',1:f'or {dest},0',-1:f'not {dest}; inc {dest}'}[n]
        b=core.assemble(asm,0x1000);ins=list(md.disasm(b,0x1000));unique[b.hex()]=dict(asm=asm,bytes=b.hex(),size=len(b),cycles=2*len(ins),instructions=len(ins),scratch=None,method='zero/identity/twos-complement exact-size candidate')
    if n in [0,1] and dest==source:
        regnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(destfull)
        raw=(b'\x66' if width==16 else b'')+bytes([0x81,(0xe0 if n==0 else 0xc8)+regnum])+bytes(width//8)
        unique[raw.hex()]=dict(asm=('and' if n==0 else 'or')+f' {dest},0 (full-width immediate encoding)',bytes=raw.hex(),size=len(raw),cycles=2,instructions=1,scratch=None,method='full-width immediate, no NOP')
    if n==0:
        for asm in [f'xor {dest},{dest}',f'and {dest},0']:
            b=core.assemble(asm,0x1000);unique[b.hex()]=dict(asm=asm,bytes=b.hex(),size=len(b),cycles=2,instructions=1,scratch=None,method='zero product, register input only')
    if n==1 and dest!=source:
        dstnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(destfull);srcnum=['eax','ecx','edx','ebx','esp','ebp','esi','edi'].index(sourcefull)
        raw=(b'\x66' if width==16 else b'')+(bytes([0x8d,(dstnum<<3)|4,0x24]) if sourcefull=='esp' else bytes([0x8d,0x40|(dstnum<<3)|srcnum,0]))
        unique[raw.hex()]=dict(asm=f'lea {dest},[{sourcefull}+0] (disp8 encoding)',bytes=raw.hex(),size=len(raw),cycles=2,instructions=1,scratch=None,method='identity into a different register')
    for r in unique.values():
        r['core_cycles']=r['cycles'];r['size_prefixes']=sum(1 for i in md.disasm(bytes.fromhex(r['bytes']),0x1000) for b in bytes(i.bytes)[:2] if b in [0x66,0x67]) if width==16 else 0
        r['cycles']+=2*r['size_prefixes']
    if n==-(1<<(width-1)) and dest==source:
        asm=f'shl {dest},{width-1}';b=core.assemble(asm,0x1000)
        unique[b.hex()]=dict(asm=asm,bytes=b.hex(),size=len(b),cycles=3+(2 if width==16 else 0),core_cycles=3,size_prefixes=1 if width==16 else 0,instructions=1,scratch=None,method='signed/unsigned coefficient equivalence modulo operand width')
    # Single-instruction alternatives first, then cycles and actual bytes.
    return sorted(unique.values(),key=lambda x:(x['instructions']!=1,x['cycles'],x['size'],x['instructions']))


def main():
    EX.mkdir(exist_ok=True)
    requested=[0,1,-1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32,33,63,64,65,100,127,128,129,160,200,240,255,256,257,320,480,512,640,768,800,960,1024,1280,4096,65536]
    rows=[]
    for n in requested:
        a=alternatives(n,'eax','eax',32,scratch='edx');rows.append(dict(multiplier=n,alternatives=a[:16],original_cycles=cycles(n)))
    (EX/'requested-constant-catalog.json').write_text(json.dumps(rows,indent=2)+'\n');print('Generated',len(rows),'constant catalogs',flush=True)


if __name__=='__main__':main()
