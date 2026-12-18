from v56_common import *
s=(ROOT/'symbolic_ntdll_tls_v56.py').read_text()
needle="        elif mnemonic=='pushfd':s.push(s.flags&bv(~0x30000))"
replacement="""        elif mnemonic=='pushal':
            saved_esp=s.r['esp']
            for name in ['eax','ecx','edx','ebx',None,'ebp','esi','edi']:s.push(saved_esp if name is None else s.r[name])
        elif mnemonic=='popal':
            for name in ['edi','esi','ebp',None,'ebx','edx','ecx','eax']:
                if name is None:s.r['esp']=s.r['esp']+bv(4)
                else:s.r[name]=s.pop()
        elif mnemonic=='xchg':
            left=s.read(args[0],md);right=s.read(args[1],md);s.write(args[0],right,md);s.write(args[1],left,md)
        elif mnemonic=='pushfd':s.push(s.flags&bv(~0x30000))"""
assert needle in s;s=s.replace(needle,replacement);put(ROOT/'symbolic_scalar_worker_v56.py',s.encode())
print('Scalar worker decoder: exact POPAD skip-ESP, PUSHAD, XCHG normal byte effects; no concurrency inferred')
