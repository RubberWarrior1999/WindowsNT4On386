"""Direct-call bytes and selected caller stack relation; no execution inference."""
from v57_common import *
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from audit_runtime_interlocked_v55 import Resident

def main():
    image=pe((REF/'sources/ntoskrnl.exe').read_bytes());memory=image.get_memory_mapped_image();md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True
    sites=[a for a in range(len(memory)-4)if memory[a]==0xe8 and(a+5+int.from_bytes(memory[a+1:a+5],'little',signed=True))&0xffffffff==0xf2c40]
    old=read(ROOT/'kernel-386-v14/ntoskrnl.exe.static.json');records=[];unclassified=[]
    captures=[]
    for name in ['paint-diagnostic386-r2','paint-startup386-r1']:
        folder=OUT/name/'reports/run';meta=read(folder/'result.json');ram=folder/'guest-ram.bin';assert sha(ram)==meta['ram_sha256']
        c=Resident.__new__(Resident);c.data=ram.read_bytes();captures.append((name,c,sha(ram)))
    for site in sites:
        start=memory.rfind(bytes.fromhex('9cfa6089e5'),max(0,site-160),site)
        row=dict(call_RVA=site,target_RVA=0xf2c40,available_static_only=True,dynamic_count_not_inferred=True)
        owner=next((x for x in old['operations']if x['stub_rva']<=site<x['stub_rva']+x['stub_size']),None)
        if owner:row['historical_codegen']=dict(original_site=owner['rva'],operation=owner['operation'],stub=owner['stub_rva'])
        if start<0:row['unclassified']='No expected owned-frame prologue found';unclassified.append(row);records.append(row);continue
        raw=memory[start:site+5];ops=list(md.disasm(raw,start));row['prefix_RVA']=start
        if not ops or ops[-1].address!=site or ops[-1].mnemonic!='call':row['unclassified']='Call candidate not decoded from frame prologue';unclassified.append(row);records.append(row);continue
        assert ops[0].mnemonic=='pushfd'and ops[1].mnemonic=='cli'and ops[2].mnemonic=='pushal'and ops[3].mnemonic=='mov'and ops[3].op_str=='ebp, esp'
        relative_SP=0;stack=[];pc_push=None;error=None
        for op in ops[4:-1]:
            if op.mnemonic=='call':
                if op.operands[0].type!=2 or op.operands[0].imm!=op.address+op.size:error='nonlocal call inside frame prefix';break
                relative_SP-=4;stack.append(('PC',op.address+op.size))
            elif op.mnemonic=='push':relative_SP-=4;stack.append(('argument',op.op_str))
            elif op.mnemonic=='pop':
                if not stack or stack[-1][0]!='PC':error='unexpected prefix pop';break
                relative_SP+=4;stack.pop()
            else:
                writes={md.reg_name(r)for r in op.regs_access()[1]}
                if 'esp'in writes or'ebp'in writes:error='unexpected frame/stack register write';break
        actual_frame=(relative_SP==-16 and len(stack)==4 and stack[-2]==('argument','ebp'))
        if error or not actual_frame:row['unclassified']=error or('Unexpected argument shape:'+str(stack));unclassified.append(row)
        row.update(source_context_is_EBP=actual_frame,callee_SP_is_EBP_minus20=actual_frame,
            saved_context_equals_helperSP_plus20=actual_frame,argument_stack=stack,prefix_bytes=raw.hex(),instructions=[dict(RVA=i.address,asm=i.mnemonic+' '+i.op_str,bytes=i.bytes.hex())for i in ops])
        snapshots=[]
        for name,c,digest in captures:
            try:
                resident=c.read(image.OPTIONAL_HEADER.ImageBase+start,len(raw));snapshots.append(dict(cohort=name,RAM_sha256=digest,prefix_same=resident==raw))
            except(ValueError,struct.error)as ex:snapshots.append(dict(cohort=name,RAM_sha256=digest,unavailable=str(ex)))
        row['resident_snapshots']=snapshots;records.append(row)
    exports=[dict(name=s.name.decode(),RVA=s.address)for s in image.DIRECTORY_ENTRY_EXPORT.symbols if s.name and s.address==0xf2c40]
    literal=[a for a in range(len(memory)-3)if memory[a:a+4]in [struct.pack('<I',0xf2c40),struct.pack('<I',image.OPTIONAL_HEADER.ImageBase+0xf2c40)]]
    emit('context-zero20/direct-caller-census.json',dict(time_UTC=utcnow(),kernel_sha256=sha(REF/'sources/ntoskrnl.exe'),raw_direct_call_candidates=len(sites),records=records,unclassified=unclassified,
        public_exports_at_helper=exports,literal_references_RVA=literal,literal_tables_not_disassembled_as_executed_code=True,
        callsite_presence_and_resident_bytes_not_dynamic_frequency=True,
        indirect_imported_other_module_callers_and_modified_pointers_not_exhausted=True,
        old_v14_codegen_manifest_not_assumed_current_whole_image_equal=True,
        no_new_CPU_or_PIT_or_OS_test_no_patch_or_admission=True))
    print('PrepareWrite direct census:',len(records),'candidates,',len(unclassified),'unclassified;',sum(r.get('saved_context_equals_helperSP_plus20',False)for r in records),'frame relations;export',exports,flush=True)

if __name__=='__main__':main()
