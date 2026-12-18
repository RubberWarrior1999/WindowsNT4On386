"""Reuse the v2 reference comparisons and add user-mode admission tests."""
from pathlib import Path
import json,copy
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_kernel_386_v2.py').read_text().split('\nresults=[]')[0]
source=source.replace("'kernel-386-v2'","'kernel-386-v3b'")
source=source.replace('rng=random.Random(seed);values=',"is_user=item.get('user',False)\n rng=random.Random(seed);values=")
source=source.replace("values['esp']=FRAME+0x74","values['esp']=0x21001000 if is_user else FRAME+0x74")
source=source.replace('0x81000040-disp','(0x21000040 if is_user else 0x81000040)-disp')
source=source.replace('assert ea>=0x80000000','assert ea>=0x10000 if is_user else ea>=0x80000000')
source=source.replace("put(u,FRAME+0x68,BASE+item['rva']);put(u,FRAME+0x6c,0x1b if guard=='user' else 8)",
 "eip=(0x77f60000 if is_user else BASE)+item['rva']\n put(u,FRAME+0x68,eip);put(u,FRAME+0x6c,8 if guard=='kernel_cs' else 0x1b if is_user or guard=='user' else 8)\n put(u,FRAME+0x74,values['esp'])\n if is_user:\n  mapping(eip,item['size']);u.mem_write(eip,bytes.fromhex(item['bytes']))\n  code_pde=0xc0300000+(eip>>22)*4;code_pte=0xc0000000+((eip>>10)&0x3ffffc)\n  mapping(code_pde,4);mapping(code_pte,4)\n  put(u,code_pde,0x1100005);put(u,code_pte,0 if guard=='code_missing' else 0x1100001 if guard=='code_supervisor' else 0x1100005)\n  import pefile\n  pp=pefile.PE(data=payload,fast_load=True);pp.parse_data_directories([0])\n  probe=next(x.address for x in pp.DIRECTORY_ENTRY_EXPORT.symbols if x.name==b'MmUserProbeAddress')\n  put(u,BASE+probe,0x7fff0000)")
source=source.replace("u.mem_write(BASE+item['rva'],b'\\x90')","u.mem_write(eip,b'\\x90')")
source=source.replace("else 0x01000003)\n  put(u,pte", "else 0x01000005 if guard=='pde_readonly' else 0x01000007 if is_user else 0x01000003)\n  put(u,pte")
source=source.replace("else 0x01000003)\n  if guard=='cross_page'", "else 0x01000003 if guard=='supervisor_page' else 0x01000007 if is_user else 0x01000003)\n  if guard=='cross_page'")
source=source.replace("put(u,pte,0x01000001 if guard=='readonly'", "put(u,pte,0 if guard=='pte_missing' else 0x01000205 if guard=='cow' else 0x01000001 if guard=='readonly'")
source=source.replace("if guard=='low_address':","if guard in ['low_address','kernel_address']:")
source=source.replace("0x70000040-item['memory']['displacement']","(0x81000040 if guard=='kernel_address' else 0x40 if is_user else 0x70000040)-item['memory']['displacement']")
source=source.replace("==BASE+item['rva']+item['size']","==eip+item['size']")
source=source.replace("==BASE+item['rva']","==eip")
source=source.replace("targets=[BASE+m['config'][x] for x in ['ret','fallback','fallthrough']]", "targets=[BASE+m['config'][x] for x in ['ret','fallback','fallthrough']]+[BASE+m['page_fault_entry']]")
source=source.replace("if guard:\n  assert got in targets[1:]", "if guard:\n  if is_user and guard in ['pde_missing','pte_missing','cow']:\n   assert got==targets[3],(guard,item,hex(got))\n   assert u.reg_read(UC_X86_REG_CR2)==ea\n   assert get(u,FRAME+0x64)==(7 if guard=='cow' else 6)\n   assert get(u,FRAME+0x68)==eip and get(u,FRAME+0x70)==flags\n   for reg,off in core.REG.items():assert get(u,FRAME+off)==values[reg]\n   assert get(u,ea)==old\n   return\n  assert got in targets[1:3]")
exec(compile(source,str(ROOT/'test_kernel_386_v2.py'),'exec'),globals())
results=[]
for name in ['ntoskrnl.exe','ntkrnlmp.exe']:
 m=json.loads((ROOT/'kernel-386-v3b'/(name+'.manifest.json')).read_text());cases=0
 for index,item in enumerate(m['items']):
  for seed in range(5):trial(m,item,seed);cases+=1
  if index==0:
   for guard in ['cpu','smp','user','bytes']:trial(m,item,1,guard);cases+=1
 memory=next(i for i in m['items'] if i['op']=='xadd' and i.get('memory',{}).get('base') in core.REG and not i['memory']['index'])
 for guard in ['pde_missing','large','readonly','user_page','vga','outside_ram','cross_page','low_address','pde_readonly']:
  trial(m,memory,1,guard);cases+=1
 for item in m['user_items']:
  item=copy.deepcopy(item);item['user']=True
  for seed in range(25):trial(m,item,seed);cases+=1
  for guard in ['cpu','smp','kernel_cs','bytes','pde_missing','large','readonly','supervisor_page','vga','outside_ram','cross_page','low_address','kernel_address','pde_readonly','code_missing','code_supervisor','pte_missing','cow']:
   trial(m,item,1,guard);cases+=1
 results.append({'kernel':name,'kernel_operations':len(m['items']),'ntdll_operations':len(m['user_items']),'cases':cases,'passed':True})
 print(results[-1],flush=True)
(ROOT/'reports/kernel-386-v3b-tests.json').write_text(json.dumps(results,indent=2))
