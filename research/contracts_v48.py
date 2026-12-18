"""R11-style, hash-bound partial summaries and dependency SCCs for NT4."""
from v48_common import *
import ast,subprocess,collections
import build_workload_v34 as compiler
from capstone import Cs,CS_ARCH_X86,CS_MODE_32

def main():
    method=ROOT.parent/'486-optimization-lab/contracts_mdl_r11_v4.py';tree=ast.parse(method.read_text());node=next(n for n in tree.body if isinstance(n,ast.FunctionDef)and n.name=='sccs');space={};exec(compile(ast.Module(body=[node],type_ignores=[]),str(method),'exec'),space);sccs=space['sccs']
    md=Cs(CS_ARCH_X86,CS_MODE_32);md.detail=True;objects={};edges={}
    def summary(name,module,p,at,size,whole_range=True):
        ins=list(md.disasm(p.get_data(at,size),at));writes=collections.defaultdict(list);memory=[];calls=[]
        for i in ins:
            for r in i.regs_access()[1]:writes[i.reg_name(r)].append(i.address)
            for o in i.operands:
                if o.type==3:memory.append(dict(rva=i.address,base=i.reg_name(o.mem.base),index=i.reg_name(o.mem.index),scale=o.mem.scale,displacement=o.mem.disp,width=o.size,access=o.access,alias_owner_lifetime_certified=False))
            if i.mnemonic in ['call','int','int3']:calls.append(dict(rva=i.address,instruction=i.mnemonic+' '+i.op_str,resolved_contract=False))
        body=dict(name=name,module=str(module),module_sha256=sha(module),entry_rva=at,code=[dict(rva=i.address,bytes=i.bytes.hex(),asm=i.mnemonic+' '+i.op_str)for i in ins],register_write_sites=dict(writes),memory=memory,calls=calls,
            normal_register_facts='local writes only; call preservation requires composition',stack='PUSH/POP/RET and argument cleanup explicitly required',
            flags='arithmetic endpoint proofs from NT4 v47 only; RF/debug paths separate',atomicity='requires exact CAS/native RMW and memory domain',
            lifetime='allocation/free/map epoch not inferred from pointer',exception_recovery='owned callback experiment; external SEH chain open',
            complete_function_range_claimed=whole_range,whole_contract_closed=False)
        blob=json.dumps(body,sort_keys=True).encode();digest=hashlib.sha256(blob).hexdigest();put(OUT/'contracts/objects'/(digest+'.json'),blob);objects[name]=dict(id=digest,path=str((OUT/'contracts/objects'/(digest+'.json')).relative_to(ROOT)),sha256=digest);edges[name]=set()
    exe=V47/'domain-lab-r3/U43LAB.EXE';p=pe(exe.read_bytes());base=p.OPTIONAL_HEADER.ImageBase
    text=subprocess.run([str(compiler.BIN/'nm.exe'),'--defined-only',str(exe)],capture_output=True,text=True,check=True).stdout
    for line in text.splitlines():
        f=line.split()
        if len(f)!=3 or not any(f[-1].startswith('_'+n)for n in ['lean_inc47','lean_dec47','lean_add47']):continue
        at=int(f[0],16)-base;items=[]
        for i in md.disasm(p.get_data(at,128),at):
            items.append(i)
            if i.mnemonic.startswith('ret'):break
        assert items[-1].mnemonic.startswith('ret');summary(f[-1],exe,p,at,items[-1].address+items[-1].size-at)
    kfile=REF/'sources/kernel32.dll';k=pe(kfile.read_bytes());summary('CAS-public',kfile,k,0x5c110,0x16b,False)
    for name,at,n in [('Increment-original',0x5110,17),('Decrement-original',0x5124,17),('ExchangeAdd-original',0x5160,15)]:summary(name,kfile,k,at,n)
    shell=REF/'consumer-images/shell32.dll';summary('SHELL32-consumer',shell,pe(shell.read_bytes()),0x28fc,21)
    # Dependency nodes retain unresolved producer obligations; no claim that a
    # syntactic cycle or a function name establishes a semantic certificate.
    for name in ['CAS-kernel','memory-manager','allocation-epoch','SEH-context','owned-recovery','general-UD-handler','source-image-identity']:
        if name not in edges:edges[name]=set()
    for n in list(objects):
        if n.startswith('_lean_'):edges[n]={'CAS-public','allocation-epoch','source-image-identity'}
    edges['CAS-public']={'CAS-kernel','SEH-context','source-image-identity'}
    edges['CAS-kernel']={'memory-manager','allocation-epoch'};edges['memory-manager']={'CAS-kernel','SEH-context'}
    edges['SEH-context']={'owned-recovery','allocation-epoch'};edges['owned-recovery']={'general-UD-handler','SEH-context','allocation-epoch'}
    edges['general-UD-handler']={'memory-manager','source-image-identity'};edges['SHELL32-consumer']={'Increment-original','allocation-epoch','source-image-identity'}
    emit('contracts/library.json',dict(schema='NT4-v48-partial-contracts',method_source=str(method),method_sha256=sha(method),other_OS_certificates_offsets_or_measurements_imported=False,
        contracts=objects,dependencies={n:sorted(v)for n,v in edges.items()},SCCs=sccs(edges),
        high_leverage_obligations=[dict(property='live allocation/map generation + all escaping aliases',could_close=['operand admission','consumer ownership','recovery validity','reuse exclusion'],closed=False),
            dict(property='exact precommit failure boundary + publication ledger',could_close=['no duplicate update','safe original-op resume','CAS failure composition'],closed=False),
            dict(property='saved entry context + full SEH/continuation ABI',could_close=['logical operation PC','GPR/flags recovery','stack repair','caller exception contract'],closed=False)],
        no_whole_contract_inferred_from_SCC=True,closed_global_exports=0,new_kernel_scheduler_or_CMPXCHG8B_changes=0))
    print('NT4 partial contracts',len(objects),'dependency SCCs',len(sccs(edges)),'whole global contracts closed 0',flush=True)
if __name__=='__main__':main()
