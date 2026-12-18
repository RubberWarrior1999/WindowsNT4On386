"""Read-only audit of 386 atomic folds in native images and installed user PEs.

This inventories decoded candidates and never changes a VM. Executable
sections may contain data; all proposals require final code/data and ABI review.
"""
from pathlib import Path
import sys,json,hashlib,collections,bisect,csv
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32,CS_GRP_CALL,CS_GRP_JUMP,CS_GRP_RET
from capstone.x86_const import X86_OP_REG,X86_OP_IMM,X86_OP_MEM
import capstone.x86_const as xc
from static_386_plan import metadata_ranges
from static_386_liveness import proof,ALIASES,optimize
from inspect_installed_boot import FAT16
OUT=ROOT/'reports/atomic-folds-study'
FAMILY=['INC','DEC','ADD','SUB','AND','OR','XOR','NOT','NEG','BTS','BTR','BTC','XCHG']
OLD=('old',)
def sha(b):return hashlib.sha256(b).hexdigest()
def const(n):return ('const',n&0xffffffff)
def unary(op,a):
    if a[0]=='const':return const(~a[1] if op=='not' else -a[1])
    if a[0]==op and op in ['not','neg']:return a[1]
    return (op,a)
def binary(op,a,b):
    if op=='sub' and a==const(0):return unary('neg',b)
    if a[0]=='const' and b[0]=='const':
        v={'add':lambda x,y:x+y,'sub':lambda x,y:x-y,'and':lambda x,y:x&y,'or':lambda x,y:x|y,'xor':lambda x,y:x^y}[op](a[1],b[1]);return const(v)
    if op=='sub' and b[0]=='const':return binary('add',a,const(-b[1]))
    if a[0]=='const' and op in ['add','and','or','xor']:a,b=b,a
    if b[0]=='const':
        n=b[1]
        if (op in ['add','or','xor'] and n==0) or op=='and' and n==0xffffffff:return a
        if op=='and' and n==0:return const(0)
        if op=='or' and n==0xffffffff:return const(0xffffffff)
        if op=='xor' and n==0xffffffff:return unary('not',a)
        if op=='add' and a==('not',OLD) and n==1:return ('neg',OLD)
        if len(a)==3 and a[0]==op and a[2][0]=='const' and op in ['add','and','or','xor']:return binary(op,a[1],binary(op,a[2],b))
    return (op,a,b)
def decode(p):
    ranges=[]
    for a,b,k in sorted(metadata_ranges(p)):
        if ranges and a<=ranges[-1][1]:ranges[-1]=(ranges[-1][0],max(b,ranges[-1][1]))
        else:ranges.append((a,b))
    starts=[a for a,b in ranges];md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;md.skipdata=True;d={};excluded=[];protected={p.OPTIONAL_HEADER.AddressOfEntryPoint}
    for sec in p.sections:
        if not sec.Characteristics&0x20000000:continue
        for i in md.disasm(sec.get_data(),sec.VirtualAddress):
            if not i.id:continue
            n=bisect.bisect_right(starts,i.address+i.size-1)-1;op=i.mnemonic.removeprefix('lock ')
            if n>=0 and ranges[n][1]>i.address:
                if op in ['cmpxchg','cmpxchg8b','xadd']:excluded.append({'rva':i.address,'asm':i.mnemonic+' '+i.op_str})
                continue
            d[i.address]=i
            if (i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL)) and i.operands[0].type==X86_OP_IMM:protected.add(i.operands[0].imm&0xffffffff)
    for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',[]).symbols if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else []:protected.add(s.address)
    for block in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]):
        for fix in block.entries:
            if fix.type==3:
                value=int.from_bytes(p.get_data(fix.rva,4),'little')-p.OPTIONAL_HEADER.ImageBase
                if value in d:protected.add(value)
    return d,protected,excluded
def flags_dead(d,start,bits):
    states={};seen=set();tests={b:getattr(xc,'X86_EFLAGS_TEST_'+b) for b in bits}
    alltests=sum(getattr(xc,'X86_EFLAGS_TEST_'+b,0) for b in ['OF','SF','ZF','AF','PF','CF','DF','IF','TF','NT','RF'])
    defs={b:sum(getattr(xc,'X86_EFLAGS_'+k+'_'+b,0) for k in ['MODIFY','RESET','SET','UNDEFINED']) for b in bits}
    def walk(pc,live):
        key=(pc,live)
        if key in states:return bool(states[key])
        if pc not in d or len(seen)>=256:return False
        states[key]=None;seen.add(pc);i=d[pc]
        if any(i.eflags&tests[b] for j,b in enumerate(bits) if live&(1<<j)):states[key]=False;return False
        reads,_=i.regs_access()
        if any(i.reg_name(r)=='eflags' for r in reads) and not i.eflags&alltests:return False
        if i.mnemonic in ['add','sub','cmp','test','and','or','xor','neg','adc','sbb']:
            for j,b in enumerate(bits):
                if i.eflags&defs[b]:live&=~(1<<j)
            if not live:states[key]=True;return True
        if i.group(CS_GRP_CALL) or i.group(CS_GRP_RET) or i.mnemonic in ['int','int3','iret','iretd']:return False
        if i.group(CS_GRP_JUMP):
            if i.operands[0].type!=X86_OP_IMM:return False
            target=i.operands[0].imm&0xffffffff;nexts=[target] if i.mnemonic=='jmp' else [target,pc+i.size]
        else:nexts=[pc+i.size]
        result=all(walk(n,live) for n in nexts);states[key]=result;return result
    return {'safe':walk(start,(1<<len(bits))-1),'flags':bits,'start_rva':start,'visited_rvas':sorted(seen)}
def memory_key(i,o):return (o.size,i.reg_name(o.mem.segment),i.reg_name(o.mem.base),i.reg_name(o.mem.index),o.mem.scale,o.mem.disp)
def expr_kind(e):
    if len(e)==3 and e[0] in ['add','and','or','xor'] and e[2]==OLD:
        e=(e[0],e[2],e[1])
    if e==OLD:return ('OR',0)
    if e==('not',OLD):return ('NOT',None)
    if e==('neg',OLD):return ('NEG',None)
    if len(e)==3 and e[1]==OLD and e[2][0] in ['const','input']:
        op=e[0];arg=e[2][1]
        if op=='add' and e[2][0]=='const':
            if arg==1:return ('INC',None)
            if arg==0xffffffff:return ('DEC',None)
            if arg&0x80000000:return ('SUB',(-arg)&0xffffffff)
        if op=='xor' and e[2]==const(0xffffffff):return ('NOT',None)
        if op in ['add','sub','and','or','xor']:return (op.upper(),arg)
    return None
def cas_loop(i,d,protected):
    nexti=d.get(i.address+i.size)
    if not nexti or nexti.mnemonic!='jne' or nexti.operands[0].type!=X86_OP_IMM:return {'status':'not_an_immediate_retry_loop'}
    start=nexti.operands[0].imm&0xffffffff;end=nexti.address+nexti.size
    if start>i.address or i.address-start>256:return {'status':'not_a_local_backward_retry'}
    if i.operands[0].type!=X86_OP_MEM or i.operands[0].size!=4 or i.operands[1].type!=X86_OP_REG:return {'status':'unsupported_width_or_register_destination'}
    dest=memory_key(i,i.operands[0]);src=i.reg_name(i.operands[1].reg)
    if dest[1] or dest[2] in ['eax','esp'] or dest[3] in ['eax','esp'] or src=='eax':return {'status':'operand_alias_or_segment_requires_special_review'}
    row={'loop_start':start,'loop_end':end,'memory_operand':i.op_str.rsplit(', ',1)[0]}
    if start==i.address:return dict(row,status='exchange_loop_candidate',replacement='XCHG',source_register=src)
    regs={r:('input',r) for r in ['eax','ebx','ecx','edx','esi','edi','ebp','esp']};regs['eax']=OLD;modified={'eax'};pc=start;block=[]
    def read(inst,o):
        if o.type==X86_OP_REG:return regs.get(inst.reg_name(o.reg),('unknown',))
        if o.type==X86_OP_IMM:return const(o.imm)
        if o.type==X86_OP_MEM and memory_key(inst,o)==dest:return OLD
        return ('unknown',)
    while pc<i.address:
        if pc not in d:return dict(row,status='undecoded_loop')
        x=d[pc];block.append(x);pc+=x.size
        if x.group(CS_GRP_JUMP) or x.group(CS_GRP_CALL) or x.group(CS_GRP_RET):return dict(row,status='guard_or_control_flow_inside_loop')
        if x.mnemonic=='nop':continue
        if x.mnemonic in ['cmp','test']:continue
        if not x.operands or x.operands[0].type!=X86_OP_REG or x.operands[0].size!=4:return dict(row,status='non_register_side_effect_or_spill')
        r=x.reg_name(x.operands[0].reg);modified.add(r);op=x.mnemonic
        if op=='mov':regs[r]=read(x,x.operands[1])
        elif op=='lea':
            mem=x.operands[1].mem
            if mem.segment or mem.index: return dict(row,status='complex_address_arithmetic')
            regs[r]=binary('add',regs.get(x.reg_name(mem.base),('unknown',)),const(mem.disp))
        elif op in ['inc','dec']:regs[r]=binary('add',regs[r],const(1 if op=='inc' else -1))
        elif op in ['not','neg']:regs[r]=unary(op,regs[r])
        elif op in ['add','sub','and','or','xor']:regs[r]=binary(op,regs[r],read(x,x.operands[1]))
        else:return dict(row,status='unsupported_loop_instruction',instruction=x.mnemonic+' '+x.op_str)
    if pc!=i.address:return dict(row,status='bad_loop_alignment')
    if all(x.mnemonic=='nop' for x in block):
        return dict(row,status='exchange_loop_candidate',replacement='XCHG',source_register=src)
    if any(r in modified for r in dest[2:4] if r):return dict(row,status='address_register_modified')
    if regs['eax']!=OLD:return dict(row,status='comparison_transformed_or_conditional_protocol',desired_expression=regs.get(src))
    kind=expr_kind(regs.get(src,('unknown',)))
    if kind is None:return dict(row,status='not_one_native_rmw_expression',desired_expression=regs.get(src))
    live={r:proof(d,end,r) for r in sorted(modified|{src})}
    entries=[hex(x) for x in protected if start<x<end and x!=start]
    approved=all(p['safe'] for p in live.values()) and not entries
    choices=[kind[0]]
    arg=kind[1]
    if isinstance(arg,int):
        bitmask=(~arg)&0xffffffff if kind[0]=='AND' else arg
        if kind[0] in ['OR','AND','XOR'] and bitmask and not bitmask&(bitmask-1):choices.append({'OR':'BTS','AND':'BTR','XOR':'BTC'}[kind[0]])
    return dict(row,status='direct_rmw_candidate' if approved else 'rmw_expression_but_outputs_or_entries_live',
                replacement=kind[0],argument=kind[1],alternatives=choices,modified_registers=sorted(modified|{src}),
                liveness=live,interior_entries=entries,restore_success_flags_with_cmp=True,desired_expression=regs[src])
def constant_before(d,addresses,index,reg):
    for a in reversed(addresses[max(0,index-12):index]):
        i=d[a]
        if i.group(CS_GRP_JUMP) or i.group(CS_GRP_CALL) or i.group(CS_GRP_RET):return None
        _,writes=i.regs_access()
        if reg not in {ALIASES.get(i.reg_name(r),i.reg_name(r)) for r in writes}:continue
        if i.mnemonic=='mov' and i.operands[0].type==X86_OP_REG and i.reg_name(i.operands[0].reg)==reg and i.operands[0].size==4 and i.operands[1].type==X86_OP_IMM:return i.operands[1].imm&0xffffffff
        if i.mnemonic in ['xor','sub'] and all(o.type==X86_OP_REG for o in i.operands) and i.operands[0].reg==i.operands[1].reg:return 0
        return None
    return None
def analyze(data,name,path,mode,known=None,already=None):
    p=pefile.PE(data=data);d,protected,excluded=decode(p);addresses=sorted(d);indices={a:n for n,a in enumerate(addresses)};rows=[]
    for at,i in d.items():
        op=i.mnemonic.removeprefix('lock ')
        if op not in ['xadd','cmpxchg','cmpxchg8b'] or known is not None and at not in known:continue
        row={'module':name,'guest_path':path,'mode':mode,'source_sha256':sha(data),'rva':at,'rva_hex':hex(at),'original':i.mnemonic+' '+i.op_str,'bytes':i.bytes.hex(),'locked':0xf0 in i.prefix}
        n=indices[at];row['context']=[{'rva':a,'asm':d[a].mnemonic+' '+d[a].op_str,'bytes':d[a].bytes.hex()} for a in addresses[max(0,n-9):n+10]]
        if op=='cmpxchg':row.update(cas_loop(i,d,protected))
        elif op=='cmpxchg8b':row.update(status='64_bit_requires_separate_proof')
        elif i.operands[0].type==X86_OP_MEM and i.operands[0].size==4 and i.operands[1].type==X86_OP_REG:
            src=i.reg_name(i.operands[1].reg);item={'rva':at,'size':i.size,'op':'xadd','bytes':i.bytes.hex(),'asm':i.mnemonic+' '+i.op_str,'source_register':src,'memory':{}}
            opt=optimize(item,d)
            if opt and any(x['rva'] in protected for x in opt['removed_dead_instructions']):opt=None
            value=constant_before(d,addresses,n,src);row['source_constant']=value
            if opt:
                finish=at+i.size+sum(len(bytes.fromhex(x['old_bytes'])) for x in opt['removed_dead_instructions'])
                alternatives=['ADD'];flagproofs={}
                if value in [1,0xffffffff]:
                    bits=['CF'] if value==1 else ['CF','AF'];fp=flags_dead(d,finish,bits);flagproofs['INC' if value==1 else 'DEC']=fp
                    if fp['safe']:alternatives.append('INC' if value==1 else 'DEC')
                if value is not None and value&0x80000000:
                    fp=flags_dead(d,finish,['OF','SF','ZF','AF','PF','CF']);flagproofs['SUB']=fp
                    if fp['safe']:alternatives.append('SUB')
                row.update(status='xadd_dead_output_candidate',replacement='ADD',alternatives=alternatives,liveness=opt['proof'],
                           removed_dead_instructions=opt['removed_dead_instructions'],flag_proofs=flagproofs,memory_operand=i.op_str.rsplit(', ',1)[0],source_register=src)
            else:row.update(status='xadd_output_or_adjusted_flags_live')
        else:row.update(status='unsupported_width_or_register_destination')
        if already and at in already:row['already_in_v15']=already[at]
        if 'loop_start' in row:row['original_loop_bytes']=p.get_data(row['loop_start'],row['loop_end']-row['loop_start']).hex()
        rows.append(row)
    return rows,excluded
def main():
    OUT.mkdir(exist_ok=True);rows=[];inventory=[];excluded=[]
    for meta in sorted((ROOT/'kernel-386-v15').glob('*.static.json')):
        m=json.loads(meta.read_text());known={x['rva'] for x in m['items'] if x['op'] in ['xadd','cmpxchg']}
        if not known:continue
        already={x['rva']:'LOCK ADD' for x in m['direct_optimizations']};already.update({x['rva']:x['optimization'] for x in m['operations'] if x.get('optimization')})
        data=(ROOT/'kernel-386-v15/source'/m['name']).read_bytes();assert sha(data)==m['source_sha256']
        found,skip=analyze(data,m['name'],m['guest_path'],'kernel',known,already);rows+=found;excluded+=skip
        inventory.append({'name':m['name'],'mode':'kernel','sites':len(found)});print(m['name'],'kernel sites',len(found),flush=True)
    native={x['guest_path'] for x in json.loads((ROOT/'reports/kernel-386-v14-extra-kernel-audit.json').read_text())['images']}
    fs=FAT16(ROOT/'vm/original-386/disk-386-v13.img');pe_count=0
    for path in fs.files:
        if path in native:continue
        data=fs.content(path)
        if not data.startswith(b'MZ'):continue
        try:p=pefile.PE(data=data,fast_load=True)
        except pefile.PEFormatError:continue
        pe_count+=1
        patterns=[b'\x0f\xb0',b'\x0f\xb1',b'\x0f\xc0',b'\x0f\xc1',b'\x0f\xc7']
        if not any(any(b in s.get_data() for b in patterns) for s in p.sections if s.Characteristics&0x20000000):continue
        name=path.rsplit('/',1)[1].lower();found,skip=analyze(data,name,path,'user');rows+=found;excluded+=skip
        if found:inventory.append({'name':name,'guest_path':path,'mode':'user','source_sha256':sha(data),'sites':len(found)});print(name,'user sites',len(found),flush=True)
    fs.close()
    (OUT/'sites.json').write_text(json.dumps(rows,indent=2)+'\n')
    summary={'family_in_scope':FAMILY,'native_sites':sum(x['mode']=='kernel' for x in rows),'user_pe_files_screened':pe_count,
             'user_sites':sum(x['mode']=='user' for x in rows),'metadata_atomic_lookalikes_excluded':len(excluded),
             'statuses':dict(collections.Counter((x['mode']+':'+x['status']) for x in rows)),
             'candidate_families':dict(collections.Counter(k for x in rows if x['status'] in ['direct_rmw_candidate','xadd_dead_output_candidate'] for k in x.get('alternatives',[]))),
             'modules':inventory,'installed':False,'limits':'Static candidates require manual code/data review and prototype tests. Bit operations return one old bit in CF, not an old DWORD. No CLI is proposed for user mode.'}
    (OUT/'summary.json').write_text(json.dumps(summary,indent=2)+'\n')
    with (OUT/'sites.csv').open('w',encoding='utf-8-sig',newline='') as f:
        fields=['module','guest_path','mode','rva_hex','original','locked','status','replacement','argument','alternatives','already_in_v15'];w=csv.DictWriter(f,fields,extrasaction='ignore');w.writeheader();w.writerows(rows)
    print(json.dumps({k:v for k,v in summary.items() if k!='modules'},indent=2),flush=True)
if __name__=='__main__':main()
