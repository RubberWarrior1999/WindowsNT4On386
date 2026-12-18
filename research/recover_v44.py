"""Exact laboratory binary recovery. Does not create or modify an NT4 ISO."""
from v44_common import *
import zlib

def make():
    rows=[]
    for lab in sorted(OUT.iterdir()):
        if not lab.is_dir()or not lab.name.startswith(('component-lab-','session-lab-','comparison-common-','observer-r2')):continue
        for file in sorted(lab.iterdir()):
            if file.suffix.lower()not in ['.exe','.dll']:continue
            data=file.read_bytes();digest=hashlib.sha256(data).hexdigest();capsule=OUT/'recovery/objects'/(digest+'.zlib');put(capsule,zlib.compress(data,9));assert zlib.decompress(capsule.read_bytes())==data
            rows.append(dict(lab=lab.name,name=file.name,sha256=digest,size=len(data),object=str(capsule.relative_to(OUT))))
    emit('recovery/manifest.json',dict(rows=rows,exact_binary_recovery=True,active_ISO_modified=False,test_disk_snapshots_included=False))
    print('Recovery capsules verified',len(rows),flush=True)

def restore(lab,destination):
    root=Path(destination).resolve();assert root.is_relative_to(ROOT)and not root.exists(),('new destination inside project required',str(root))
    rows=[r for r in read(OUT/'recovery/manifest.json')['rows']if r['lab']==lab];assert rows,lab
    root.mkdir(parents=True)
    for row in rows:
        assert Path(row['name']).name==row['name'];data=zlib.decompress((OUT/row['object']).read_bytes());assert len(data)==row['size']and hashlib.sha256(data).hexdigest()==row['sha256'];put(root/row['name'],data)
    print('Exact recovery verified',lab,len(rows),str(root),flush=True)

if __name__=='__main__':
    if len(sys.argv)==2 and sys.argv[1]=='make':make()
    else:assert len(sys.argv)==4 and sys.argv[1]=='restore';restore(sys.argv[2],sys.argv[3])
