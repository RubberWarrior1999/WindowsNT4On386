"""Portable local-evidence gate; cannot manufacture a reclamation certificate."""
CLASSES=('direct','indirect','computed_reads','code_copies','external_consumers','relocations','exceptions','publication','load_unload','concurrency')
def assess(identity,evidence,validate_artifact=None):
    required=('project','image_sha256','payload_sha256','CPU','instrumentation_sha256')
    if any(not identity.get(k) for k in required):raise ValueError('Incomplete local identity')
    blocked=[]
    if validate_artifact is None:blocked.append('local-artifact-verifier-unavailable')
    if evidence.get('identity')!=identity:blocked.append('foreign-or-unbound-evidence')
    for kind in CLASSES:
        item=evidence.get('closure',{}).get(kind,{})
        if item.get('status')!='proved' or not item.get('artifact_sha256'):blocked.append(kind)
        elif validate_artifact is not None and validate_artifact(identity,kind,item) is not True:blocked.append('unverified:'+kind)
    for name in ['functional','exception','concurrency','stability','CPU_cost']:
        item=evidence.get('tests',{}).get(name,{})
        if item.get('passed') is not True or not item.get('artifact_sha256'):blocked.append('test:'+name)
        elif validate_artifact is not None and validate_artifact(identity,'test:'+name,item) is not True:blocked.append('unverified-test:'+name)
    if evidence.get('active_consumers',[]):blocked.append('active-consumers')
    if evidence.get('unknown_read_states',0):blocked.append('unreadable-states')
    return dict(eligible=not blocked,blockers=blocked,certified_bytes=evidence.get('region_bytes',0) if not blocked else 0,frequency_inherited=False,certificate_inherited=False)
