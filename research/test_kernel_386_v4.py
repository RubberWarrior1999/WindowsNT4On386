"""Kernel/NTDLL v3b comparisons plus dynamically relocated NTFS trials."""
from pathlib import Path
import json,copy
ROOT=Path(__file__).resolve().parent
setup=(ROOT/'test_kernel_386_v3.py').read_text().split('exec(compile')[0]
exec(compile(setup,str(ROOT/'test_kernel_386_v3.py'),'exec'),globals())
source=source.replace('kernel-386-v3b','kernel-386-v4')
source=source.replace("is_user=item.get('user',False)", "is_driver=item.get('driver',False);module_base=0x85000000+(seed%3)*0x100000\n is_user=item.get('user',False)")
source=source.replace("eip=(0x77f60000 if is_user else BASE)", "eip=(module_base if is_driver else 0x77f60000 if is_user else BASE)")
source=source.replace("if guard=='bytes':", "if is_driver:\n  mapping(eip,item['size']);u.mem_write(eip,bytes.fromhex(item['bytes']))\n  node=0x84000000;head=BASE+m['module_list_rva'];mapping(node,4096)\n  put(u,head,head if guard=='module_missing' else node);put(u,node,head)\n  put(u,node+0x18,module_base);put(u,node+0x20,0x60000);put(u,node+0x2c,16);put(u,node+0x30,node+0x80)\n  put(u,node+0x40,0 if guard=='module_checksum' else m['driver_checksum'])\n  u.mem_write(node+0x80,('fast.sys' if guard=='module_name' else 'NTFS.SYS' if seed%2 else 'ntfs.sys').encode('utf-16le'))\n if guard=='bytes':")
exec(compile(source,str(ROOT/'test_kernel_386_v2.py'),'exec'),globals())
results=[]
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((ROOT/'kernel-386-v4'/(name+'.manifest.json')).read_text());cases=0
 for item in m['items']:
  for seed in range(5):trial(m,item,seed);cases+=1
 for guard in ['cpu','smp','user','bytes']:trial(m,m['items'][0],1,guard);cases+=1
 memory=next(i for i in m['items'] if i['op']=='xadd' and i.get('memory',{}).get('base') in core.REG and not i['memory']['index'])
 for guard in ['pde_missing','large','readonly','user_page','vga','outside_ram','cross_page','low_address','pde_readonly']:
  trial(m,memory,1,guard);cases+=1
 for item in m['user_items']:
  item=copy.deepcopy(item);item['user']=True
  for seed in range(25):trial(m,item,seed);cases+=1
  for guard in ['cpu','smp','kernel_cs','bytes','pde_missing','large','readonly','supervisor_page','vga','outside_ram','cross_page','low_address','kernel_address','pde_readonly','code_missing','code_supervisor','pte_missing','cow']:
   trial(m,item,1,guard);cases+=1
 for item in m['driver_items']:
  item=copy.deepcopy(item);item['driver']=True
  for seed in range(5):trial(m,item,seed);cases+=1
 memory=copy.deepcopy(m['driver_items'][0]);memory['driver']=True
 for guard in ['cpu','smp','user','bytes','pde_missing','large','readonly','user_page','vga','outside_ram','cross_page','low_address','pde_readonly','module_missing','module_checksum','module_name']:
  trial(m,memory,1,guard);cases+=1
 results.append({'kernel':name,'kernel_operations':len(m['items']),'ntdll_operations':len(m['user_items']),'ntfs_operations':len(m['driver_items']),'cases':cases,'passed':True})
 print(results[-1],flush=True)
(ROOT/'reports/kernel-386-v4-tests.json').write_text(json.dumps(results,indent=2))
