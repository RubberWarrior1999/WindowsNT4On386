"""Fresh authorized runners; never edit expired coordinator sources."""
from v58_common import *

def main():
    source=ROOT/'run_guest_v57.py';text=source.read_text()
    replacements=[('from v57_common import *','from v58_common import *'),('from vm_preflight_v57 import require_idle','from vm_preflight_v58 import require_idle'),
        ('from storage_v57 import','from storage_v58 import'),("'v57 closing window reached'","'v58 closing window reached'"),
        ('v57_close_requested','v58_close_requested'),("read(OUT/'parent-resumption.json')['WORK_equals_verified_delta']","resumption_verified()"),
        ("'Verify exact v56 parent before preparation'","'Verify exact v57 parent before preparation'"),
        ("choices=[ROOT/'performance-v56/CAS-window386-r1-compact-checkpoint.json']","choices=[ROOT/read(PARENT/'FINAL-RECEIPT-20261211.json')['latest_working_disk_checkpoint']]"),
        ("read(OUT/'aggregate-ROM-r2-qualification.json')","read(ROOT/'performance-v55/aggregate-ROM-r2-qualification.json')"),
        ("read(OUT/'aggregate-host-qualification-r2.json')","read(ROOT/'performance-v55/aggregate-host-qualification-r2.json')")]
    for a,b in replacements:
        assert a in text,a;text=text.replace(a,b)
    compile(text,'run_guest_v58.py','exec');put(ROOT/'run_guest_v58.py',text.encode())
    cp=ROOT/'checkpoint_private_v57.py';t=cp.read_text().replace('from v57_common import *','from v58_common import *').replace('from storage_v57 import','from storage_v58 import')
    compile(t,'checkpoint_private_v58.py','exec');put(ROOT/'checkpoint_private_v58.py',t.encode())
    emit('runtime-v58-source-provenance.json',dict(time_UTC=utcnow(),original_guest_source_sha256=sha(source),new_guest_source_sha256=sha(ROOT/'run_guest_v58.py'),
        original_checkpoint_source_sha256=sha(cp),new_checkpoint_source_sha256=sha(ROOT/'checkpoint_private_v58.py'),replacements=replacements,
        new_deadline_only_in_new_source=True,parent_sources_unchanged=True,no_disks_prepared_or_VM_started=True,
        shared_lock_before_preparation=True,WORK_exact_latest_sealed_delta_required=True,old_qualified_observer_certificates_referenced_not_replayed=True))
    print('Fresh v58 guest/checkpoint runners prepared; no WORK edit or launch',flush=True)

if __name__=='__main__':main()
