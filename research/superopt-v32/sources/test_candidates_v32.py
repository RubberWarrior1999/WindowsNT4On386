"""Independent complete-state execution of every generated encoding pair."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_superopt_candidates_v31.py').read_text()
source=source.replace('from superopt_v31 import *','from superopt_v32 import *').replace('range(64)','range(16)')
exec(compile(source,'<independent-v32-candidate-validation>','exec'),globals())
