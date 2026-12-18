"""v7 suite plus relocated WIN32K instruction and module admission tests."""
from pathlib import Path
import json,copy
ROOT=Path(__file__).resolve().parent
setup=(ROOT/'test_kernel_386_v7.py').read_text().replace('kernel-386-v7','kernel-386-v8')
exec(compile(setup,str(ROOT/'test_kernel_386_v7.py'),'exec'),globals())
# Rebuild the established trial with generic driver-name/checksum/size fields.
assert "put(u,node+0x20,0x60000)" in source
source=source.replace("put(u,node+0x20,0x60000)","put(u,node+0x20,item.get('module_size',0x60000))")
source=source.replace("put(u,node+0x2c,16)","put(u,node+0x2c,2*len(item.get('module_name','ntfs.sys')))")
source=source.replace("m['driver_checksum']","item.get('module_checksum',m['driver_checksum'])")
source=source.replace("('fast.sys' if guard=='module_name' else 'NTFS.SYS' if seed%2 else 'ntfs.sys')", "('fast.sys' if guard=='module_name' else item.get('module_name','ntfs.sys').upper() if seed%2 else item.get('module_name','ntfs.sys'))")
exec(compile(source,str(ROOT/'test_kernel_386_v2.py'),'exec'),globals())
for result in results:
 m=json.loads((ROOT/'kernel-386-v8'/(result['kernel']+'.manifest.json')).read_text())
 cases=0
 for original in m['win32k_items']:
  item=copy.deepcopy(original)
  item.update(driver=True,module_name='win32k.sys',module_checksum=m['win32k_checksum'],module_size=m['win32k_size'])
  for seed in range(25):trial(m,item,seed);cases+=1
  for guard in ['cpu','smp','user','bytes','module_missing','module_checksum','module_name']:
   trial(m,item,1,guard);cases+=1
  if 'memory' in item:
   for guard in ['pde_missing','pte_missing','cow','large','readonly','user_page','vga','outside_ram','cross_page','low_address','pde_readonly']:
    trial(m,item,1,guard);cases+=1
 result['win32k_operations']=len(m['win32k_items']);result['win32k_cases']=cases;result['cases']+=cases
 print(result,flush=True)
(ROOT/'reports/kernel-386-v8-tests.json').write_text(json.dumps(results,indent=2))
