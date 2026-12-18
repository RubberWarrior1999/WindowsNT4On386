"""Exact-length encoding grammar over every demonstrated NT4 arithmetic window."""
from ssa_exact_v35 import *
from cache_semantic_v35 import SemanticCache
from proof_registers_v35 import pure35
import struct,hashlib

def encodings(i):
    o=i.operands;out={bytes(i.bytes)};op=i.mnemonic
    if not o or o[0].type!=1 or o[0].size not in [1,2,4]:return out
    width=o[0].size*8;name=i.reg_name(o[0].reg);reg=portable.GPRS.index(FAMILIES[name][0]);prefix=b'\x66' if width==16 else b''
    if width==8:reg={'al':0,'cl':1,'dl':2,'bl':3,'ah':4,'ch':5,'dh':6,'bh':7}[name]
    if len(o)>1 and o[1].type==1 and o[1].size==o[0].size:
        other=i.reg_name(o[1].reg);src=portable.GPRS.index(FAMILIES[other][0]) if width!=8 else {'al':0,'cl':1,'dl':2,'bl':3,'ah':4,'ch':5,'dh':6,'bh':7}[other]
        pairs={'mov':(0x88,0x8a),'add':(0x00,0x02),'or':(0x08,0x0a),'adc':(0x10,0x12),'sbb':(0x18,0x1a),'and':(0x20,0x22),'sub':(0x28,0x2a),'xor':(0x30,0x32),'cmp':(0x38,0x3a)}
        if op in pairs:
            a,b=pairs[op];out.add(prefix+bytes([a+(width!=8),0xc0+(src<<3)+reg]));out.add(prefix+bytes([b+(width!=8),0xc0+(reg<<3)+src]))
        if op=='xchg':
            if width==8:out.add(bytes([0x86,0xc0+(src<<3)+reg]))
            else:out.update(portable.xchg_encodings(FAMILIES[name][0],FAMILIES[other][0],width))
        if op=='test':out.add(prefix+bytes([0x84+(width!=8),0xc0+(reg<<3)+src]))
    if len(o)>1 and o[-1].type==2:
        imm=o[-1].imm&((1<<width)-1);data=imm.to_bytes(width//8,'little');signed_imm=imm-(1<<width) if imm>>(width-1) else imm
        groups={'add':0,'or':1,'adc':2,'sbb':3,'and':4,'sub':5,'xor':6,'cmp':7}
        if op in groups:
            group=groups[op];out.add(prefix+bytes([0x80 if width==8 else 0x81,0xc0+(group<<3)+reg])+data)
            if width!=8 and -128<=signed_imm<=127:out.add(prefix+bytes([0x83,0xc0+(group<<3)+reg,signed_imm&255]))
            if reg==0:out.add(prefix+bytes([group*8+4+(width!=8)])+data)
        if op=='mov':
            out.add(prefix+bytes([(0xb0 if width==8 else 0xb8)+reg])+data);out.add(prefix+bytes([0xc6 if width==8 else 0xc7,0xc0+reg])+data)
        if op=='imul' and len(o)==3 and o[1].type==1 and width in [16,32]:
            src=portable.GPRS.index(FAMILIES[i.reg_name(o[1].reg)][0]);out.add(prefix+bytes([0x69,0xc0+(reg<<3)+src])+data)
            if -128<=signed_imm<=127:out.add(prefix+bytes([0x6b,0xc0+(reg<<3)+src,signed_imm&255]))
    if op in ['inc','dec','not','neg']:
        group={'inc':0,'dec':1,'not':2,'neg':3}[op];out.add(prefix+bytes([(0xfe if width==8 else 0xff) if op in ['inc','dec'] else (0xf6 if width==8 else 0xf7),0xc0+(group<<3)+reg]))
        if width!=8 and op in ['inc','dec']:out.add(prefix+bytes([(0x40 if op=='inc' else 0x48)+reg]))
    # Alternate operand widths are proposals, not an equivalence assumption.
    # The full-entry proof must establish every preserved high bit and flag.
    for code in list(out):
        if width==32 and op in ['mov','add','sub','and','or','xor','cmp','inc','dec','not','neg','xchg']:
            candidate=b'\x66'+code
            try:
                decoded=instructions(candidate)
                if len(decoded)==1 and decoded[0].size==len(candidate):out.add(candidate)
            except ValueError:pass
    if width==32 and op in ['mov','imul','add','sub','and','or','xor','cmp','inc','dec','not','neg','xchg']:
        low={'eax':'ax','ebx':'bx','ecx':'cx','edx':'dx','esi':'si','edi':'di','ebp':'bp'}
        parts=[]
        for operand in o:
            if operand.type==1 and i.reg_name(operand.reg) in low:parts.append(low[i.reg_name(operand.reg)])
            elif operand.type==2:
                value=operand.imm&65535;parts.append(str(value-65536 if value&32768 else value))
            else:parts=[];break
        if parts:
            try:out.add(assemble(op+' '+','.join(parts),32))
            except Exception:pass
    return out

def proposals(window):
    old=bytes.fromhex(window['old']);target=len(old);sources={old}|{bytes.fromhex(a) for a in window['seeds']};candidates=set()
    for raw in sorted(sources,key=lambda b:(len(b),b)):
        ii=instructions(raw);options=[]
        for i in ii:
            opts=encodings(i)
            if i.mnemonic=='lea':
                opts.update(exact_encodings(bytes(i.bytes),n)[0] for n in range(2,9) if exact_encodings(bytes(i.bytes),n))
            options.append(sorted(opts,key=lambda b:(len(b),b)))
        # Dynamic programming on exact byte budget, retaining diverse opcodes
        # and operand widths. No executable fillers or new data accesses.
        states={0:[b'']}
        for opts in options:
            after=collections.defaultdict(list)
            for size,programs in states.items():
                for prefix in programs:
                    for code in opts:
                        if size+len(code)<=target:after[size+len(code)].append(prefix+code)
            states={s:list(dict.fromkeys(v))[:32] for s,v in after.items()}
        candidates.update(states.get(target,[]))
        if len(candidates)>=96:break
    answer=[]
    for raw in sorted(candidates):
        if raw==old:continue
        try:
            pure35(raw)
            if any(i.mnemonic=='nop' for i in instructions(raw)):continue
        except (ValueError,z.Z3Exception):continue
        answer.append(raw.hex())
    return dict(window=window,candidates=answer[:96],exact_bytes=target,complete=False,heuristic_cap=96)

def inventory():
    rows={}
    def add(module,rva,old,alternatives,source,frequency=None):
        key=(module,rva,old,source)
        if key not in rows:rows[key]=dict(id=hashlib.sha256(repr(key).encode()).hexdigest(),module=module,rva=rva,old=old,source_sha256=source,seeds=[],frequency=frequency)
        rows[key]['seeds']=sorted(set(rows[key]['seeds'])|{a['new'] for a in alternatives if a['proof']['proved']})
    for file in ['candidates.json','ssa/actual-candidates.json']:
        for r in json.loads((DEST/file).read_text()):add(r['module'],r.get('location',r.get('rva')),r['old'],r['alternatives'],r['source_sha256'])
    for r in json.loads((SSA/'hot-candidates.json').read_text()):
        for s in r['stages']:add(r['module'],r['rva'],s['old'],(s['SSA'] or {}).get('alternatives',[])+s['modular_continuation']['alternatives'],r['source_sha256'],r['frequency'])
    for file in ['ssa-exact-14.json','ssa-exact-14-XCHG.json']:
        for r in json.loads((OUT/file).read_text()):
            for s in r['stages']:add(r['module'],r['rva'],r['old'],s['alternatives'],r['source_sha256'],r['frequency'])
    for r in json.loads((OUT/'additional-hot-NTOS.json').read_text()):
        for s in r['stages']:add(r['module'],r['rva'],s['old'],s['SSA']['alternatives']+s['exact']['alternatives'],r['source_sha256'],r['profile']['hits'])
    return sorted((r for r in rows.values() if r['seeds']),key=lambda r:(-(r['frequency'] or 0),r['module'],r['rva']))
