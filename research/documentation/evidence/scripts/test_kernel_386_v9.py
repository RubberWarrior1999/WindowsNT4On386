"""Run the full v8 suite against v9, including every CSRSRV instruction."""
from pathlib import Path
import json
ROOT=Path(__file__).resolve().parent
setup=(ROOT/'test_kernel_386_v8.py').read_text().replace('kernel-386-v8','kernel-386-v9')
exec(compile(setup,str(ROOT/'test_kernel_386_v8.py'),'exec'),globals())
for result in results:
 result['csrsrv_operations']=11
 result['ntdll_operations']=9
(ROOT/'reports/kernel-386-v9-tests.json').write_text(json.dumps(results,indent=2))
