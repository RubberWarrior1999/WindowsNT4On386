from pathlib import Path
import sys,runpy
here=Path(__file__).resolve().parent
sys.path[:0]=[str(here),str(here.parents[2])]
name=sys.argv.pop(1)
assert name in ['compact_graphics_v24.py','test_compact_graphics_v24.py','verify_compact_graphics_v24.py','trace_compact_transfers_v24.py','document_optimization_v24.py']
runpy.run_path(str(here/name),run_name='__main__')
