"""Same-size Boolean encodings: proposals, not an automatic cave allocator."""
from boolean_v24 import *
from equivalent_encoding_v23 import alu_variants
from test_arithmetic_v23 import semantic

def main():
    folder=ROOT/'boolean-v24';allrows=[];seen=set();reject=collections.Counter()
    files=list(folder.glob('*.json'))+list((folder/'advanced').glob('*.json'))
    for path in files:
        report=json.loads(path.read_text())
        if 'candidates' not in report or 'module' not in report:continue
        key=report['module'];source=OUT/'source'/key
        if not source.exists():continue
        for row in report['candidates']:
            if row['status']!='value_and_flags_qualified':continue
            old=bytes.fromhex(row['original']);short=bytes.fromhex(row['new_bytes']);options=[]
            if not 1<=len(old)<=8:reject['outside initializer record size']+=1;continue
            if not short:
                # One LEA can encode a full-register identity in 3/4/6/7 bytes
                # without affecting flags or dereferencing an address.
                first=decode(old)[0];names=[first.reg_name(o.reg) for o in first.operands if o.type==X86_OP_REG]
                if names:
                    reg=FAMILIES[names[0]][0];code=asm(f'lea {reg},[{reg}]')
                    options += [bytes.fromhex(x['bytes']) for x in alu_variants(code) if x['size']==len(old)]
            elif len(decode(short))==1:
                options += [bytes.fromhex(x['bytes']) for x in alu_variants(short) if x['size']==len(old)]
            options=list(dict.fromkeys(options))
            if not options:reject['no measured-profitable exact encoding yet']+=1;continue
            new=options[0];proof=prove(old,new)
            if not proof:reject['bitvector inequivalence']+=1;continue
            identity=(key,row['rva'],new)
            if identity in seen:continue
            seen.add(identity)
            allrows.append(dict(module=key,rva=row['rva'],end_rva=row['end_rva'],bytes=len(old),original=old.hex(),replacement=new.hex(),kind='BOOLEAN_EXACT_ENCODING',identity=row['identity'],old_asm=row['old_asm'],new_asm=[text(i) for i in decode(new)],proof=proof,prior_flag_proof=row['flags_proof'],old_core_cycles_386=row['old_core_cycles_386'],new_core_cycles_386=cycles386(decode(new)),installed=False,release_blocker='computed/shared entries, final liveness recheck, profile frequency and actual-encoding timing; no region is declared free'))
    (folder/'exact-size-candidates.json').write_text(json.dumps(dict(candidates=allrows,rejections=dict(reject),installed=0,bytes_freed=0,executed_NOPs_added=0),indent=2)+'\n');print('Exact-size Boolean proposals',len(allrows),dict(reject),flush=True)

if __name__=='__main__':main()
