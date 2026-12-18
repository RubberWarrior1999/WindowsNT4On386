"""Apply the user's explicit increase from 5 GB to 10 GB; retain old evidence."""
from v51_common import *
import time

def main():
    path=ROOT/'storage_v51.py';before=path.read_bytes();digest=sha(path)
    put(OUT/'methods/storage_v51-budget5.py',before)
    text=before.decode().replace('V51 incremental peak budget: 5 GB','V51 incremental peak budget: 10 GB')
    assert '4_950_000_000'in text and 'peak_budget_bytes=5_000_000_000'in text
    text=text.replace('4_950_000_000','9_950_000_000').replace('5 GB peak budget','10 GB peak budget').replace('peak_budget_bytes=5_000_000_000','peak_budget_bytes=10_000_000_000')
    path.write_bytes(text.encode())
    emit('storage-policy-update-r2.json',dict(UTC=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        user_explicitly_authorized_net_growth_bytes=10_000_000_000,previous_growth_budget=5_000_000_000,
        previous_policy_source_sha256=digest,new_policy_source_sha256=sha(path),
        previous_policy_snapshot='methods/storage_v51-budget5.py',
        operational_reserve_bytes=25_000_000_000,freeze_large_below_bytes=35_000_000_000,
        low_storage_only_at_bytes=25_000_000_000,bookkeeping_margin_bytes=50_000_000,
        previous_5GB_preflight_records_preserved=True,other_projects_resources_still_considered=True))
    print('V51 growth budget updated to 10 GB; 25 GB reserve and 35 GB large-file floor unchanged',flush=True)

if __name__=='__main__':main()
