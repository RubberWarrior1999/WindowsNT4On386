"""Reference instruction/guard tests for both kernels and all user DLL variants."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_kernel_386_v4.py').read_text().replace('kernel-386-v4','kernel-386-v6')
needle="exec(compile(source,str(ROOT/'test_kernel_386_v2.py'),'exec'),globals())"
assert needle in source
source=source.replace(needle,"source=source.replace('eip=(module_base if is_driver else 0x77f60000 if is_user else BASE)',\"eip=(module_base if is_driver else item.get('image_base',0x77f60000) if is_user else BASE)\")\n"+needle)
source=source.replace("'ntdll_operations':len(m['user_items'])", "'user_operations':len(m['user_items']),'ntdll_operations':len(m['user_items'])-len(m['kernel32_items']),'kernel32_operations':len(m['kernel32_items'])")
exec(compile(source,str(ROOT/'test_kernel_386_v4.py'),'exec'),globals())
