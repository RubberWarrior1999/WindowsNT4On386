"""Read small requested evidence files from a stopped own v51 VM only."""
from v51_common import *
from inspect_installed_boot import FAT16

def main():
    name=sys.argv[1];folder=OUT/name
    assert folder.resolve().is_relative_to(OUT.resolve())
    assert (OUT/(name+'-queue-status.json')).exists()or(OUT/(name+'-result.json')).exists(),'Need a completed launcher record, including failures'
    wanted=sys.argv[2:];assert wanted and all('/'not in n and'\\'not in n and n.upper()==n for n in wanted)
    found={n:[]for n in wanted}
    for disk in ['boot-cd-classic.img','disk-cas-lab.img']:
        fs=FAT16(folder/'vm'/disk)
        try:
            for name in wanted:
                if '/'+name in fs.files:
                    data=fs.content('/'+name);assert len(data)<=4_000_000
                    found[name].append(dict(disk=disk,data=data))
        finally:fs.close()
    rows=[]
    for name,matches in found.items():
        assert len(matches)<=1,('Ambiguous guest file',name)
        if matches:
            put(folder/name,matches[0]['data']);rows.append(dict(name=name,disk=matches[0]['disk'],sha256=sha(folder/name),bytes=len(matches[0]['data'])))
        else:rows.append(dict(name=name,missing=True))
    tag=hashlib.sha256(json.dumps(wanted).encode()).hexdigest()[:12]
    emit(folder.name+'-extraction-'+tag+'.json',dict(cohort=folder.name,files=rows,
        stopped_cohort_verified_by_completed_launcher=True,disks_read_only=True,missing_not_filled=True))
    print(rows,flush=True)

if __name__=='__main__':main()
