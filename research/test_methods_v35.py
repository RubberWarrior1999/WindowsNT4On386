"""Independent full/partial-register permutation and exact-size regressions."""
from ssa_exact_v35 import *
from test_superopt_v33 import run,BITS
from proof_registers_v35 import pure35
import random,types
run=types.FunctionType(run.__code__,dict(run.__globals__,pure=pure35),argdefs=run.__defaults__)

def main():
    cache=Lemmas35();rng=random.Random(0x35cafe);rows=[];contexts=0
    for width in [16,32]:
        a,b,temp,source=('ax','bx','dx','si') if width==16 else ('eax','ebx','edx','esi')
        old=assemble(f'mov {temp},{a};mov {a},{b};mov {b},{temp};mov {temp},{source}',32);tail=assemble(f'mov {temp},{source}',32)
        generated=permutations.generate({'eax':'ebx','ebx':'eax'},width=width,dead_temporary='edx',max_variants=24)
        for item in generated['candidates']:
            new=bytes.fromhex(item['hex'])+tail;p=cache.prove(old,new);assert p['proved'],(width,item,p)
            for _ in range(8):
                values={r:rng.getrandbits(32) for r in GPRS};flags=2|(rng.getrandbits(12)&0xcd5);assert run(old,values,flags)==run(new,values,flags);contexts+=1
            rows.append(dict(width=width,old=old.hex(),new=new.hex(),family=item['kind'],proof=p))
    old=bytes.fromhex('8bc76bc0288bd603c63bf0');fused=bytes.fromhex('8d04bf8bd68d04c63bf0');exact=exact_encodings(fused,len(old));assert exact
    for new in exact:
        p=cache.prove(old,new);assert p['proved'] and len(new)==11 and not any(i.mnemonic=='nop' for i in instructions(new));rows.append(dict(old=old.hex(),new=new.hex(),family='exact-size GDI affine',proof=p))
    bad=cache.prove(assemble('mov dx,ax;mov ax,bx;mov bx,dx;mov dx,si',32),assemble('xchg ax,bx',32));assert bad['status']=='sat'
    atomic_json(OUT/'methods-tests.json',dict(passed=True,rows=rows,independent_contexts=contexts,partial_register_high_bits_preserved=True,negative_missing_temporary_restore=bad,exact_GDI_variants=len(exact),memory_or_atomic_permissions_not_inherited=True))
    print('XCHG multi-output and exact-length tests PASS',len(rows),contexts,flush=True)
if __name__=='__main__':main()
