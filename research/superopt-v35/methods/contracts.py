"""XP386 v46 conservative domain partitioning, with cross-project isolation."""
import json,hashlib
import bench_common  # bundled Z3 path; shared model dependencies
import contract_pareto_v47 as coverage
from xp386_pareto import measured_pareto as xp_integration_pareto
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(',',':')).encode()).hexdigest()
REQUIRED=['preconditions','observable_state','memory_exceptions','atomicity']
def validate(context):
    for k in ['project','source_sha256','window','architecture','functional_contract','integration_certificate']:
        if k not in context:raise ValueError('Missing independent contract field: '+k)
    if any(k not in context['functional_contract'] for k in REQUIRED):raise ValueError('Incomplete functional contract')
    if context['architecture'].get('code_bits') not in [16,32]:raise ValueError('Unsupported architectural model')
    return digest(context)
def partition(row):
    c=row['context'];validate(c)
    # Certificates never travel to another project, source image or CPU profile.
    return digest({k:c[k] for k in ['project','source_sha256','window','architecture','functional_contract']}),row['CPU']
def research_pareto(rows):
    eligible=[];pending=[]
    for r in rows:
        validate(r['context']);m=r.get('measurement')
        if not r.get('proof',{}).get('accepted') or not m or m.get('source')!='calibrated-PIT-whole-window' or m.get('CPU')!=r['CPU'] or m.get('contract_id')!=digest(r['context']):pending.append(r);continue
        eligible.append(r)
    normalized=[]
    for n,r in enumerate(eligible):
        c=r['context'];m=r['measurement']
        universe={k:c[k] for k in ['project','source_sha256','window','architecture']}
        # Opaque contracts are identical-only. A caller may supply an independently
        # proved BV coverage contract; its full universe is rebound locally.
        contract=coverage.opaque(c['functional_contract'],universe,verified=True)
        explicit=r.get('coverage_contract')
        if explicit and explicit.get('universe')==universe and r.get('coverage_certificate')==digest([r['new'],c,explicit]):contract=explicit
        normalized.append(dict(id=str(n),bytes=r['bytes'],contract=contract,cost=dict(kind='measured',CPU=r['CPU'],model=m.get('model','86Box-private-v26'),environment='PIT whole window u1/u16',workload=digest(universe),metric='cycles relative to same original',lower=m['cost_low'],upper=m['cost_high'],evidence=m['source'])))
    result=coverage.frontier(normalized);keep={int(r['id']) for r in result['front']}
    return dict(front=[r for n,r in enumerate(eligible) if n in keep],dominated=[r for n,r in enumerate(eligible) if n not in keep],pending=pending,integration_authorized=False,contract_witnesses=result['witnesses'],contract_policy=coverage.POLICY)
def integration_pareto(rows):
    # Retain XP386's exact admission requirements. Separate partitions add OS,
    # architecture and certificate lineage before calling its original function.
    groups={}
    for r in rows:
        validate(r['context']);groups.setdefault(partition(r),[]).append(r)
    out=dict(front=[],eligible=[],pending=[])
    for rs in groups.values():
        converted=[]
        for r in rs:
            c=r['context'];certificate=c['integration_certificate'];m=r.get('measurement') or {}
            valid=bool(certificate and certificate.get('project')==c['project'] and certificate.get('source_sha256')==c['source_sha256'] and certificate.get('CPU')==r['CPU'] and certificate.get('contract_id')==digest({k:v for k,v in c.items() if k!='integration_certificate'}))
            converted.append(dict(id=r['id'],module=c['source_sha256'],function=c['window'],choice_group=c['window'],CPU=r['CPU'],source_sha256=c['source_sha256'],new=r['new'],new_size=r['bytes'],functional_contract=c['functional_contract'],functional_UNSAT=r.get('proof',{}).get('accepted',False),references_certified=valid and certificate.get('references_certified',False),exception_contract_certified=valid and certificate.get('exception_contract_certified',False),timing=dict(CPU=r['CPU'],source_sha256=c['source_sha256'],whole_sequence_measured=bool(m),input_domain_verified=m.get('input_domain_verified',False),cycles_saved_lower_bound=-m['cost_high'] if m else None)))
        q=xp_integration_pareto(converted)
        for k in out:out[k]+=q[k]
    return out
