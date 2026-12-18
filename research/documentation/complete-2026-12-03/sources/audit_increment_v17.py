"""Whole-image direct CFG, entry, relocation and liveness review of 198 calls."""
from pathlib import Path
import sys,json,hashlib,collections,bisect
ROOT=Path(__file__).resolve().parent
sys.path[:0]=[str(ROOT/'tools/python'),str(ROOT.parent/'xp486-cpuid/tools/python')]
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86_const import X86_OP_MEM
from static_386_plan import metadata_ranges
from static_386_liveness import proof
from audit_atomic_folds import flags_dead
from inspect_installed_boot import FAT16
OUT=ROOT/'kernel-386-v17';REPORT=ROOT/'reports/kernel-386-v17-increment-review.json'
def sha(b):return hashlib.sha256(b).hexdigest()

class Flow:
    def __init__(self,p):
        self.p=p;self.lite={};self.edges=[];self.details={}
        self.md=Cs(CS_ARCH_X86,CS_MODE_32);self.md.detail=True
        md=Cs(CS_ARCH_X86,CS_MODE_32);md.skipdata=True
        ranges=metadata_ranges(p);self.verified_data=[]
        # MSVBVM50 embeds this class-name string in .text and PUSHes its
        # relocated address. Its ASCII bytes decode to a spurious JB into the
        # middle of a real CALL. Confirm both the exact data and its use.
        if p.get_section_by_rva(0xea98) and p.get_data(0xea98,15)==b'ThunderRT5Main\0' and p.get_data(0xea6f,5)==b'\x68'+(p.OPTIONAL_HEADER.ImageBase+0xea98).to_bytes(4,'little'):
            ranges.append((0xea98,0xeaa7,'verified_window_class_string'))
            self.verified_data.append({'start':0xea98,'end':0xeaa7,'kind':'referenced_ThunderRT5Main_class_name'})
        self.ranges=[]
        for a,b,_ in sorted(ranges):
            if self.ranges and a<=self.ranges[-1][1]:self.ranges[-1]=(self.ranges[-1][0],max(b,self.ranges[-1][1]))
            else:self.ranges.append((a,b))
        self.starts=[a for a,b in self.ranges]
        for sec in p.sections:
            if not sec.Characteristics&0x20000000:continue
            for a,n,m,o in md.disasm_lite(sec.get_data(),sec.VirtualAddress):
                if m=='.byte' or self.metadata(a,n):continue
                self.lite[a]=(n,m,o)
                if m.startswith('j') or m in ['call','loop','loope','loopne']:
                    try:t=int(o,0)&0xffffffff
                    except ValueError:continue
                    self.edges.append((a,t))
        self.exports={s.address for s in getattr(p,'DIRECTORY_ENTRY_EXPORT',[]).symbols} if hasattr(p,'DIRECTORY_ENTRY_EXPORT') else set()
        self.roots={p.OPTIONAL_HEADER.AddressOfEntryPoint}|self.exports
        self.fixes={e.rva for b in getattr(p,'DIRECTORY_ENTRY_BASERELOC',[]) for e in b.entries if e.type==3}
        self.pointers={f:int.from_bytes(p.get_data(f,4),'little')-p.OPTIONAL_HEADER.ImageBase for f in self.fixes}
        self.taken={a for a in self.pointers.values() if a in self.lite and not self.metadata(a,1)}
        self.direct=self.walk(self.roots)
        self.address_taken=self.walk(self.taken)
        # Detail only the forward cones needed for liveness. Full image CFG
        # and all direct entry checks use the fast complete instruction index.
    def metadata(self,a,n):
        pos=bisect.bisect_right(self.starts,a+n-1)-1
        return pos>=0 and self.ranges[pos][1]>a
    def ensure(self,a):
        if a in self.lite:return True
        sec=self.p.get_section_by_rva(a)
        if sec is None or not sec.Characteristics&0x20000000 or self.metadata(a,1):return False
        raw=self.p.get_data(a,15);i=next(self.md.disasm(raw,a),None)
        if i is None or self.metadata(a,i.size):return False
        self.lite[a]=(i.size,i.mnemonic,i.op_str);self.details[a]=i
        if i.mnemonic.startswith('j') or i.mnemonic in ['call','loop','loope','loopne']:
            try:self.edges.append((a,int(i.op_str,0)&0xffffffff))
            except ValueError:pass
        return True
    def successors(self,a):
        n,m,o=self.lite[a]
        if m.startswith('ret') or m in ['int','int3','iret','iretd','ud2','hlt']:return []
        if m.startswith('j') or m in ['loop','loope','loopne']:
            try:t=int(o,0)&0xffffffff
            except ValueError:return []
            return [t] if m=='jmp' else [t,a+n]
        if m=='call':
            try:t=int(o,0)&0xffffffff
            except ValueError:return [a+n]
            return [a+n,t]
        return [a+n]
    def walk(self,roots):
        seen=set();todo=list(roots)
        while todo:
            a=todo.pop()
            if a in seen or not self.ensure(a):continue
            n,_,_=self.lite[a]
            if self.metadata(a,n):continue
            seen.add(a);todo.extend(self.successors(a))
        return seen
    def cone(self,start,limit=512):
        todo=[start];seen=set()
        while todo and len(seen)<limit:
            a=todo.pop()
            if a in seen or a not in self.lite:continue
            seen.add(a);n,m,o=self.lite[a]
            if self.metadata(a,n):continue
            if a not in self.details:
                i=next(self.md.disasm(self.p.get_data(a,n),a));assert i.size==n;self.details[a]=i
            if m=='call' or m.startswith('ret') or m in ['int','int3','iret','iretd']:continue
            todo.extend(self.successors(a))
        return self.details

def main():
    source=json.loads((ROOT/'reports/kernel-386-v16-atomic-callers.json').read_text())
    candidates=[x for x in source['sites'] if x['strategy']=='local_LOCK_INC_candidate'];assert len(candidates)==198
    OUT.mkdir(exist_ok=True);(OUT/'user-source').mkdir(exist_ok=True)
    fs=FAT16(ROOT/'vm/original-386/disk-386-v16.img');rows=[];modules=[];cache={}
    for path in sorted({x['guest_path'] for x in candidates}):
        data=fs.content(path);digest=sha(data);name=path.rsplit('/',1)[1].lower()
        if digest in cache:p,f=cache[digest]
        else:
            p=pefile.PE(data=data);f=Flow(p);cache={digest:(p,f)}
        oldfile=OUT/'user-source'/name
        if oldfile.exists():assert oldfile.read_bytes()==data
        else:oldfile.write_bytes(data)
        slots={s.address:(dep.dll.lower(),s.name) for dep in p.DIRECTORY_ENTRY_IMPORT for s in dep.imports}
        group=[]
        for old in [x for x in candidates if x['guest_path']==path]:
            a=int(old['call_rva'],16);raw=p.get_data(a,6);reasons=[]
            row={'module':name,'guest_path':path,'source_sha256':digest,'rva':a,'rva_hex':hex(a),
                 'original_bytes':raw.hex(),'previous_inventory_source_sha256':old['source_sha256']}
            if raw.hex()!=old['call_bytes'] or raw[:2]!=b'\xff\x15':reasons.append('not_exact_six_byte_absolute_IAT_CALL')
            if a not in f.lite or f.lite[a][:2]!=(6,'call'):reasons.append('not_an_instruction_boundary')
            if f.metadata(a,6):reasons.append('overlaps_PE_metadata')
            i=next(f.md.disasm(raw,a))
            if not (i.mnemonic=='call' and i.operands[0].type==X86_OP_MEM and not i.operands[0].mem.base and not i.operands[0].mem.index):reasons.append('unsupported_call_operand')
            slot=i.operands[0].mem.disp&0xffffffff
            if slots.get(slot)!=(b'kernel32.dll',b'InterlockedIncrement'):reasons.append('not_Kernel32_Increment_import')
            interior_edges=[(o,t) for o,t in f.edges if a<t<a+6]
            interior_pointers=[(o,t) for o,t in f.pointers.items() if a<t<a+6]
            if interior_edges or interior_pointers or any(a<t<a+6 for t in f.exports):reasons.append('interior_entry')
            fix=sorted(x for x in f.fixes if a<=x<a+6)
            if fix!=[a+2]:reasons.append('unexpected_relocation_layout')
            reach='entry_export_direct' if a in f.direct else 'address_taken_code_root' if a in f.address_taken else 'unproven'
            if reach=='unproven':reasons.append('no_rooted_code_reachability')
            d=f.cone(a+6);eax=proof(d,a+6,'eax');cf=flags_dead(d,a+6,['CF'])
            if not eax['safe']:reasons.append('EAX_not_dead_on_all_paths')
            if not cf['safe']:reasons.append('CF_not_dead_on_all_paths')
            context=[(at,*f.lite[at]) for at in sorted(f.lite) if a-16<=at<=a+32]
            row.update(iat_rva=slot-p.OPTIONAL_HEADER.ImageBase,reachability=reach,
                full_image_instruction_count=len(f.lite),rooted_reachable_instruction_count=len(f.direct|f.address_taken),verified_data_ranges=f.verified_data,
                eax_liveness_proof=eax,cf_liveness_proof=cf,interior_edges=interior_edges,interior_pointers=interior_pointers,
                replaced_relocations=fix,context=context,accepted=not reasons,reasons=reasons)
            rows.append(row);group.append(row)
        modules.append({'name':name,'guest_path':path,'source_sha256':digest,'candidates':len(group),'accepted':sum(x['accepted'] for x in group)})
        print(name,len(group),'candidates;',sum(x['accepted'] for x in group),'accepted',flush=True)
    fs.close()
    result={'version':'v17','candidate_path_sites':198,'accepted_path_sites':sum(x['accepted'] for x in rows),
            'rejected_path_sites':sum(not x['accepted'] for x in rows),'statuses':dict(collections.Counter(r for x in rows for r in x['reasons'])),
            'reachability':dict(collections.Counter(x['reachability'] for x in rows)),
            'modules':modules,'sites':rows,'installed':False,
            'method':'Full-image executable instruction index, entry/export and address-taken code roots, recursive direct CFG; all-path EAX/CF proof and every direct edge/export/HIGHLOW code pointer checked against each replacement window.',
            'limits':'No exhaustive resolution of dynamically computed indirect control flow or modified code. Address-taken roots include vtable/callback/code-table entries; unknown reachability is rejected. Exact source hashes and ordinary Windows user-memory semantics are required.'}
    REPORT.write_text(json.dumps(result,indent=2)+'\n');print({k:v for k,v in result.items() if k not in ['sites','modules']},flush=True)
if __name__=='__main__':main()
