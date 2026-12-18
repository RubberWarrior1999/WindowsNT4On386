"""Bounded addition-chain synthesis driven by constants in exact NT4 images.

Coefficient search proposes programs; independent bit-vector execution proves
whole register windows. It never establishes reference or memory certificates.
"""
from v45_common import *
import collections,itertools,functools,importlib,time
sys.dont_write_bytecode=True;sys.path.append(str(ROOT.parent/'win2000-386-plan'))
engine=importlib.import_module('synth_x86_perf_v61');exact=importlib.import_module('exact_encoding_perf_v62');engine.OUT=OUT/'SMT'
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_IMM,X86_OP_REG,X86_OP_MEM
from audit_increment_v17 import Flow

@functools.lru_cache(None)
def chains(k,keep_source):
    """Beam search over affine coefficients, with reusable source and accumulator."""
    if k==0:return [('xor D,D',)]
    if k==1:return [('mov D,S',)]
    bound=max(abs(k)*2+16,64);front=[(1,())];best=collections.defaultdict(list);goals=[];seen={}
    for depth in range(6):
        fresh=[]
        for c,program in front:
            proposals=[(-c,'neg D')]
            for n in range(1,min(31,max(4,abs(k).bit_length()+1))+1):proposals.append((c<<n,'shl D,'+str(n)))
            for scale in [2,4,8]:proposals.append((c*(1+scale),f'lea D,[D+D*{scale}]'))
            proposals.append((c*2,'add D,D'))
            if keep_source:
                proposals +=[(c+1,'add D,S'),(c-1,'sub D,S')]
                for scale in [1,2,4,8]:
                    proposals +=[(c+scale,f'lea D,[D+S*{scale}]'),(1+c*scale,f'lea D,[S+D*{scale}]')]
            for n,asm in proposals:
                if abs(n)>bound or n==c:continue
                p=program+(asm,);cost=sum(3 if a.startswith('shl')else 2 for a in p)
                key=(n,len(p));score=(cost,len(p))
                if key in seen and seen[key]<score:continue
                seen[key]=score
                if n==k:goals.append(p)
                else:fresh.append((n,p))
        # Preserve diversity rather than claiming an exhaustive shortest chain.
        unique={}
        for c,p in fresh:
            rank=(len(p)*2+(k-c).bit_count(),len(p),sum(len(a)for a in p))
            if c not in unique or rank<unique[c][0]:unique[c]=(rank,p)
        front=[(c,p)for c,(_,p)in sorted(unique.items(),key=lambda t:t[1][0])[:128]]
    return sorted(set(goals),key=lambda p:(sum(3 if a.startswith('shl')else 2 for a in p),len(p),p))[:32]

def programs(k,dst,src,width):
    if dst=='esp' or src=='esp':return []
    result=[]
    if width==16:
        # 32-bit address calculations truncate into the 16-bit destination.
        wide={'ax':'eax','bx':'ebx','cx':'ecx','dx':'edx','si':'esi','di':'edi','bp':'ebp'}
        if dst not in wide or src not in wide:return []
    for chain in chains(k,src!=dst):
        lines=[]
        if src!=dst and chain and not chain[0].startswith(('mov','xor')):lines.append(f'mov {dst},{src}')
        for text in chain:
            if text.startswith('lea')and width==16:
                text=text.replace('lea D,','lea '+dst+',').replace('D',wide[dst]).replace('S',wide[src])
            else:text=text.replace('D',dst).replace('S',src)
            if text!=f'mov {dst},{dst}':lines.append(text)
        try:code=engine.s.d.asm(';'.join(lines),0)if lines else b''
        except Exception:continue
        result.append(code)
    return sorted(set(result),key=lambda c:(len(c),c))

def main():
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;rows=[];models={str(Path(m.__file__).resolve()):sha(m.__file__)for m in [engine,engine.s,engine.s.m,exact]}
    sources={p.name:p for p in (REF/'consumer-images').glob('*')if p.suffix.lower()in['.dll','.exe','.sys']};sources.update({p.name:p for p in (REF/'sources').glob('*')})
    priority=['gdi32.dll','user32.dll','win32k.sys','kernel32.dll','ntdll.dll','ntoskrnl.exe'];names=priority+sorted(set(sources)-set(priority))
    reused={}
    for x in read(REF/'synthesis-catalog.json')['rows']:
        for mode in x['two_modes'].values():
            for a in mode:reused[(x['old'],a['new'])]=a['proof']
    for name in names:
        file=sources[name]
        try:p=pe(file.read_bytes());flow=Flow(p)
        except (ValueError,pefile.PEFormatError):continue
        fixes=flow.fixes;count=0
        for at,(size,op,args)in sorted(flow.lite.items()):
            if op not in ['imul','mul']:continue
            i=next(md.disasm(p.get_data(at,15),at));item=dict(module=name,image_sha256=sha(file),rva=at,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str,rooted=at in flow.direct or at in flow.address_taken,alternatives=[],certified=False)
            if op=='mul'or len(i.operands)==1:item['status']='DOUBLE_WIDTH_NOT_TRANSFORMED';rows.append(item);continue
            if any(o.type==X86_OP_MEM for o in i.operands):item['status']='MEMORY_FAULT_CONTRACT_REQUIRED';rows.append(item);continue
            if len(i.operands)!=3 or i.operands[-1].type!=X86_OP_IMM:item['status']='CONSTANT_REGISTER_REQUIRES_ALL_PREDECESSOR_PROOF';rows.append(item);continue
            dst=i.reg_name(i.operands[0].reg);src=i.reg_name(i.operands[1].reg);width=i.operands[0].size*8;k=i.operands[-1].imm
            item.update(multiplier=k,width=width,immediate_bytes=i.imm_size,fixups=[f for f in fixes if at<=f<at+i.size])
            if not item['rooted']:item['status']='DISASSEMBLY_MATCH_ONLY';rows.append(item);continue
            # Include preceding MOV and up to five following register operations.
            begin=at;previous=[a for a,(n,_,_)in flow.lite.items()if a+n==at]
            if len(previous)==1:
                pre=next(md.disasm(p.get_data(previous[0],15),previous[0]))
                if pre.mnemonic=='mov'and len(pre.operands)==2 and all(o.type==X86_OP_REG for o in pre.operands)and pre.reg_name(pre.operands[0].reg)==src and dst==src:
                    begin=pre.address;src=pre.reg_name(pre.operands[1].reg)
            following=[];cursor=at+i.size
            while len(following)<5 and cursor in flow.lite:
                q=next(md.disasm(p.get_data(cursor,15),cursor))
                if q.mnemonic not in ['mov','add','sub','lea','shl','sal','and','or','xor','cmp','test']or any(o.type==X86_OP_MEM for o in q.operands)and q.mnemonic!='lea':break
                following.append(q);cursor+=q.size
                if q.mnemonic in ['cmp','test']:break
            suffix=b''.join(bytes(q.bytes)for q in following);old=p.get_data(begin,at+i.size-begin)+suffix
            alternatives=[]
            for code in programs(k,dst,src,width):
                alternatives.append(code+suffix)
                # Fuse a trailing shift with a later ADD, including intervening
                # register moves. Full-window Z3 checks all reordered outputs.
                ins=list(md.disasm(code,0))
                if ins and ins[-1].mnemonic=='shl'and 0<ins[-1].operands[1].imm<=3:
                    n=ins[-1].operands[1].imm
                    for pos,q in enumerate(following):
                        if q.mnemonic=='add'and q.reg_name(q.operands[0].reg)==dst and q.operands[1].type==X86_OP_REG:
                            other=q.reg_name(q.operands[1].reg)
                            if other!='esp':
                                lea=engine.s.d.asm(f'lea {dst},[{other}+{dst}*{1<<n}]',0);alternatives.append(code[:-ins[-1].size]+b''.join(bytes(a.bytes)for a in following[:pos])+lea+b''.join(bytes(a.bytes)for a in following[pos+1:]))
            accepted=[];rejected=collections.Counter();interior=[(a,t)for a,t in flow.edges if begin<t<begin+len(old)]
            for candidate in sorted(set(alternatives),key=lambda c:(len(c),c))[:24]:
                if candidate==old:continue
                try:
                    cached=reused.get((old.hex(),candidate.hex()));proof=cached or engine.prove(old,candidate)
                except (ValueError,KeyError,Exception)as error:rejected[type(error).__name__]+=1;continue
                if proof.get('proved'):
                    a=dict(new=candidate.hex(),bytes_saved=len(old)-len(candidate),proof=proof,reused_v44_proof=bool(cached),measured_costs=None,reference_exception_certificate=False);accepted.append(a)
                else:rejected[proof.get('result',proof.get('reason','UNKNOWN'))]+=1
            item.update(status='BOUNDED_SEARCH',window_rva=begin,old=old.hex(),alternatives=accepted,rejections=dict(rejected),interior_static_references=interior,window_fixups=[f for f in fixes if begin<=f<begin+len(old)],all_code_observers_closed=False)
            rows.append(item);count+=1
        print('Multiply corpus',name,count,'constant register sites',flush=True)
    assert all(sha(path)==digest for path,digest in models.items())
    emit('multiply-catalog.json',dict(rows=rows,models=models,search='bounded beam addition/subtraction/shift/SIB chains, not exhaustive',basis_source='constants decoded from exact NT4 images',costs_from_other_images_imported=False,production_integrations=0,space=dict(potential=None,certified=0,assigned=0,reused=0)))

if __name__=='__main__':main()
