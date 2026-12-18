"""v6 semantic suite plus native kernel/NTFS paging and COW retry guards."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_kernel_386_v6.py').read_text()
source=source.replace(".replace('kernel-386-v4','kernel-386-v6')", ".replace('kernel-386-v4','kernel-386-v7')")
needle="exec(compile(source,str(ROOT/'test_kernel_386_v4.py'),'exec'),globals())"
assert needle in source
injection='''
needle2="exec(compile(source,str(ROOT/'test_kernel_386_v2.py'),'exec'),globals())"
patch="source=source.replace(\\\"if is_user and guard in ['pde_missing','pte_missing','cow']:\\\",\\\"if guard in ['pde_missing','pte_missing','cow']:\\\")\\n"
patch+="source=source.replace(\\\"(7 if guard=='cow' else 6)\\\",\\\"((7 if guard=='cow' else 6) if is_user else (3 if guard=='cow' else 2))\\\")\\n"
patch+="source=source.replace(\\\"0x01000205 if guard=='cow'\\\",\\\"(0x01000205 if is_user else 0x01000201) if guard=='cow'\\\")\\n"
source=source.replace(needle2,patch+needle2)
source=source.replace("['pde_missing','large','readonly','user_page'", "['pde_missing','pte_missing','cow','large','readonly','user_page'")
source=source.replace("'pde_readonly','module_missing'", "'pde_readonly','pte_missing','cow','module_missing'")
'''
source=source.replace(needle,injection+'\n'+needle)
exec(compile(source,str(ROOT/'test_kernel_386_v6.py'),'exec'),globals())
