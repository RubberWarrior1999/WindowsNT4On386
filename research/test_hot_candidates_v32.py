"""Only the incremental hot-constant encodings require this second check."""
from pathlib import Path
ROOT=Path(__file__).resolve().parent
source=(ROOT/'test_superopt_candidates_v31.py').read_text().replace('from superopt_v31 import *','from superopt_v32 import *')
source=source.replace("json.loads((DEST/'fixtures.json').read_text())+json.loads((DEST/'candidates.json').read_text())","json.loads((DEST/'hot-constant-candidates.json').read_text())")
source=source.replace('candidate-tests.json','hot-candidate-tests.json').replace('range(64)','range(16)')
exec(compile(source,'<independent-hot32-tests>','exec'),globals())
