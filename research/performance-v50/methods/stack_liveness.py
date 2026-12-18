"""Conservative byte-level dead-stack-write analysis for Performance contracts.

No Windows offsets, implicit red zone, memory permissions or integration grants.
The caller supplies source-bound paths; unresolved indirect paths remain pending.
"""
import hashlib

OBSERVER_OBLIGATIONS=('alias_closure','physical_alias_and_code_nonalias','escaped_pointer_closure','reentry_closure',
    'exception_observer_closure','asynchronous_observer_closure','stack_lifetime_closure')
MEMORY_XCHG_OBLIGATIONS=('ordinary_RAM','operand_read_write_permissions',
    'alignment_and_page_crossing','implicit_lock_order_and_concurrency',
    'fault_restart_and_unwind','real_Windows_MM_AB')

def expression(value,z,variables):
    if isinstance(value,int):return z.BitVecVal(value&0xffffffff,32)
    if isinstance(value,str):
        if value not in variables:variables[value]=z.BitVec(value,32)
        return variables[value]
    if set(value)=={'add'}:
        out=z.BitVecVal(0,32)
        for v in value['add']:out+=expression(v,z,variables)
        return out
    if set(value)=={'mul'}:
        a,k=value['mul'];assert isinstance(k,int);return expression(a,z,variables)*k
    raise ValueError('Unsupported address expression')

def predicate(value,z,variables):
    if value is None:return z.BoolVal(True)
    op,*args=value
    if op=='and':return z.And(*[predicate(a,z,variables) for a in args])
    if op=='or':return z.Or(*[predicate(a,z,variables) for a in args])
    if op=='not':return z.Not(predicate(args[0],z,variables))
    a,b=(expression(x,z,variables) for x in args)
    return {'eq':lambda:a==b,'ne':lambda:a!=b,'ult':lambda:z.ULT(a,b),'ule':lambda:z.ULE(a,b)}[op]()

def bound_evidence(record,identity):
    """Evidence references must be independently checked by the caller.

    A source-bound claim is not itself a proof: verified=True is accepted only
    from the verifier, never directly from an optimization proposal.
    """
    def digest(value):return isinstance(value,str) and len(value)==64 and all(c in '0123456789abcdef' for c in value.lower())
    return bool(isinstance(record,dict) and record.get('verified') is True and
        record.get('identity')==identity and isinstance(record.get('artifact_sha256'),str)
        and digest(record['artifact_sha256']) and digest(record.get('verifier_sha256')))

def analyze(problem,z,timeout_ms=1000):
    identity=problem['identity'];assert all(k in identity for k in ['project','image_sha256','CPU','contract'])
    assert identity['contract']=='Performance'
    variables={};checks=[];hazards=[];paths=[];pending=[]
    def query(name,condition):
        solver=z.Solver();solver.set(timeout=timeout_ms);solver.add(condition);raw=solver.to_smt2();status=str(solver.check())
        checks.append(dict(name=name,status=status,query=raw,sha256=hashlib.sha256(raw.encode()).hexdigest(),counterexample=str(solver.model()) if status=='sat' else None))
        return status
    writes=problem['residual_writes'];assert writes and all(0<w['width']<=64 for w in writes)
    addresses=[expression(w['address'],z,variables)+i for w in writes for i in range(w['width'])]
    pre=predicate(problem.get('precondition'),z,variables)
    # An inconsistent entry contract proves every implication vacuously. It is
    # not an applicable optimization; UNKNOWN likewise cannot establish a domain.
    entry_status=query('entry-domain-satisfiable',pre)
    if entry_status!='sat':
        pending.append(dict(reason='UNSAT_ENTRY_PRECONDITION' if entry_status=='unsat' else 'UNKNOWN_ENTRY_PRECONDITION',status=entry_status))
    for n,path in enumerate(problem['paths']):
        domain=z.And(pre,predicate(path.get('condition'),z,variables));reachable=query(f'path-{n}-reachable',domain)
        if reachable=='unsat':paths.append(dict(index=n,status='UNREACHABLE'));continue
        if reachable=='unknown':pending.append(dict(path=n,reason='UNKNOWN_REACHABILITY'));continue
        live=[z.BoolVal(True) for a in addresses];local=[]
        for k,event in enumerate(path['events']):
            kind=event['kind'];when=predicate(event.get('condition'),z,variables)
            if kind=='overwrite':
                if not bound_evidence(event.get('same_value_evidence'),identity):
                    pending.append(dict(path=n,event=k,reason='UNVERIFIED_OVERWRITE'));continue
                start=expression(event['address'],z,variables);width=event['width'];assert 0<width<=64
                live=[z.And(v,z.Not(z.And(when,z.Or(*[a==start+i for i in range(width)])))) for a,v in zip(addresses,live)]
                continue
            if kind in ['read','escape','call','reentry','exception','asynchronous']:
                if bound_evidence(event.get('nonobserver_evidence'),identity):continue
                if event.get('width') is None or kind=='escape' and event.get('reachable_extent')!='bounded':overlap=z.Or(*live)
                else:
                    start=expression(event['address'],z,variables);width=event['width'];assert 0<width<=4096
                    overlap=z.Or(*[z.And(v,z.Or(*[a==start+i for i in range(width)])) for a,v in zip(addresses,live)])
                status=query(f'path-{n}-event-{k}-{kind}',z.And(domain,when,overlap))
                if status!='unsat':
                    record=dict(path=n,event=k,kind=kind,status=status,reason='MAY_OBSERVE_RESIDUAL_WRITE' if status=='sat' else 'UNKNOWN_ALIAS')
                    (hazards if status=='sat' else pending).append(record);local.append(record)
            else:raise ValueError('Unmodeled stack event: '+kind)
        end=query(f'path-{n}-residual-at-boundary',z.And(domain,z.Or(*live)))
        lifetime=bound_evidence(path.get('dead_at_boundary_evidence'),identity)
        if end!='unsat' and not lifetime:pending.append(dict(path=n,reason='LIVE_OR_UNKNOWN_BYTES_AT_BOUNDARY',status=end))
        paths.append(dict(index=n,status='NO_REACHABLE_READ' if not local else 'OBSERVED',residual_at_boundary=end,dead_boundary_contract=lifetime))
    # No guessed paths: enumerate the uncovered entry/path domain explicitly.
    conditions=[predicate(p.get('condition'),z,variables) for p in problem['paths']]
    cover=query('path-domain-coverage',z.And(pre,z.Not(z.Or(*conditions))))
    if cover!='unsat' or not problem.get('CFG_closed',False):pending.append(dict(reason='INCOMPLETE_CFG_OR_ENTRY_CLOSURE',domain_status=cover))
    evidence=problem.get('observer_evidence',{});missing=[k for k in OBSERVER_OBLIGATIONS if not bound_evidence(evidence.get(k),identity)]
    memory=problem.get('replacement_kind')=='memory_XCHG'
    missing_memory=[k for k in MEMORY_XCHG_OBLIGATIONS if not bound_evidence(problem.get('memory_evidence',{}).get(k),identity)] if memory else []
    return dict(identity=identity,checks=checks,hazards=hazards,pending=pending,paths=paths,entry_domain_status=entry_status,
        source_path_analysis_passed=not hazards and not pending,
        missing_observer_contracts=missing,missing_memory_XCHG_contracts=missing_memory,
        functional_contract_ready=not hazards and not pending and not missing and not missing_memory,
        certified_free_bytes=0,integration_certificate=None,
        residual_writes_need_not_be_preserved_if_proved_dead=True,
        memory_XCHG_implicit_lock=memory,
        observer_contract_scope='Only intervals where residual bytes remain live; after the proved common overwrite, later observers cannot distinguish that residue. No requirement to preserve dead writes merely for debug-trace identity.',
        memory_model='32-bit linear byte addresses; physical aliases and instruction-fetch self-aliases require their separate source-bound closure',
        scope='Dead-write analysis only. Layout, code readers, references, CPU-specific measured benefit and integration are separate gates.')
