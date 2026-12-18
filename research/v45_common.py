"""Independent v45 destinations; read-only reuse of qualified v44 evidence."""
from v44_common import ROOT,read,sha,put,pe,pefile,Path,json,os,sys,struct
import hashlib
REF=ROOT/'performance-v44';OUT=ROOT/'performance-v45';OUT.mkdir(exist_ok=True)
def emit(name,value):put(OUT/name,(json.dumps(value,indent=2)+'\n').encode())
