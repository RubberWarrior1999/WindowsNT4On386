from v51_common import *
import re
tag=sys.argv[1]if len(sys.argv)>1 else'repro-r1'
assert re.fullmatch('[A-Za-z0-9_-]+',tag)
source=(ROOT/'replay_SMT_v51.py').read_text()
old="emit('SMT-fresh-replay.json'";assert source.count(old)==1
source=source.replace(old,"emit('SMT-replays/"+tag+".json'")
exec(compile(source,'<fresh replay with immutable output tag>','exec'),dict(__name__='__main__'))
