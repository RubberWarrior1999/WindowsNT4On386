"""All existing v9 instruction/module/paging guards, on the v11 kernels."""
from pathlib import Path
import sys,builtins,json
ROOT=Path(__file__).resolve().parent
if '--user-only' in sys.argv:
 saved_results=json.loads((ROOT/'reports/kernel-386-v11-tests.json').read_text())
 assert len(saved_results)==2 and all(x['passed'] for x in saved_results)
 def definitions_only(text,filename,mode):
  if filename.endswith('test_kernel_386_v2.py') or filename.endswith('test_kernel_386_v4.py'):
   text=text.split('\nresults=[]')[0]
  elif filename.endswith('test_kernel_386_v8.py') or filename.endswith('test_kernel_386_v9.py'):
   text=text.split('\nfor result in results:')[0]
  return builtins.compile(text,filename,mode)
 compile=definitions_only
source=(ROOT/'test_kernel_386_v9.py').read_text().replace('kernel-386-v9','kernel-386-v11')
# v9 executes the v8 suite by reading that file and replacing v8 output paths.
source=source.replace(".replace('kernel-386-v8','kernel-386-v9')", ".replace('kernel-386-v8','kernel-386-v11')")
exec(compile(source,str(ROOT/'test_kernel_386_v9.py'),'exec'),globals())
if '--user-only' in sys.argv:
 compile=builtins.compile
 results=saved_results

# Reuse the actual reference comparisons with kernel CS and a low TEB-like
# operand. Instruction/module routing stays kernel-mode; data pages are user.
user_source=source.replace('0x81000040','0x7ffdf0c4')
user_source=user_source.replace('else ea>=0x80000000','else ea>=0x10000')
user_source=user_source.replace('else 0x01000003)','else 0x01000007)')
user_source=user_source.replace('(0x01000205 if is_user else 0x01000201)','0x01000205')
user_source=user_source.replace("if guard=='readonly'", "if guard=='readonly'")
user_source=user_source.replace('u.mem_write(BASE+number,bytes([2 if guard==\'smp\' else 1]))',
 'u.mem_write(BASE+number,bytes([2 if guard==\'smp\' else 1]))\n import pefile\n pp=pefile.PE(data=payload,fast_load=True);pp.parse_data_directories([0])\n probe=next(x.address for x in pp.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b\'MmUserProbeAddress\')\n put(u,BASE+probe,0x7fff0000)')
# Refuse a supervisor PDE even when the PTE is user-writable.
user_source=user_source.replace("0 if guard=='pde_missing'", "0x01000003 if guard=='pde_supervisor' else 0 if guard=='pde_missing'")
user_source=user_source.replace("0 if guard=='pte_missing'", "0x01000005 if guard=='plain_user_ro' else 0 if guard=='pte_missing'")
user_source=user_source.replace("if guard in ['low_address','kernel_address']:", "if guard in ['low_address','kernel_address','low_probe','probe_limit']:")
user_source=user_source.replace("(0x81000040 if guard=='kernel_address' else 0x40 if is_user else 0x70000040)", "(0x80000000 if guard=='kernel_address' else 0x40 if guard=='low_probe' else 0x7fff0000 if guard=='probe_limit' else 0x40 if is_user else 0x70000040)")
user_source=user_source.replace('u.reg_write(UC_X86_REG_EBP,FRAME);',
 "if guard in ['low_probe','probe_limit']:\n  r=item['memory']['base'];put(u,FRAME+core.REG[r],(0x40 if guard=='low_probe' else 0x7fff0000)-item['memory']['displacement'])\n u.reg_write(UC_X86_REG_EBP,FRAME);")
ns={'__file__':str(ROOT/'test_kernel_386_v2.py')};exec(compile(user_source,str(ROOT/'test_kernel_386_v2.py'),'exec'),ns)
extra=[]
for result in results:
 m=json.loads((ROOT/'kernel-386-v11'/(result['kernel']+'.manifest.json')).read_text());cases=0
 items=[dict(x) for x in m['items'] if x.get('memory',{}).get('base') in ['ecx','ebx','ebp','esi','edi'] and not x['memory']['index']]
 for original in m['win32k_items']:
  if original.get('memory',{}).get('base') not in ['ecx','ebx','ebp','esi','edi'] or original['memory']['index']:continue
  item=dict(original);item.update(driver=True,module_name='win32k.sys',module_checksum=m['win32k_checksum'],module_size=m['win32k_size']);items.append(item)
 for item in items:
  for seed in range(5):ns['trial'](m,item,seed);cases+=1
 item=next(x for x in items if x['op']=='cmpxchg')
 for guard in ['cpu','smp','user','bytes','pde_missing','pte_missing','cow','large','readonly','supervisor_page','pde_supervisor','plain_user_ro','vga','outside_ram','cross_page','pde_readonly','low_probe','probe_limit']:
  ns['trial'](m,item,1,guard);cases+=1
 result['kernel_user_operand_cases']=cases;result['cases']+=cases
 extra.append(dict(kernel=result['kernel'],cases=cases,passed=True));print(extra[-1],flush=True)
(ROOT/'reports/kernel-386-v11-tests.json').write_text(json.dumps(results,indent=2))
(ROOT/'reports/kernel-386-v11-user-operand-tests.json').write_text(json.dumps(extra,indent=2))
