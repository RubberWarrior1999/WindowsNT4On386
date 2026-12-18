"""Versioned adapters; absent contracts are retained, never inferred equivalent."""
import copy
import contract_pareto_v47 as C

def contract(row,context=None):
    if row.get('contract'):return row['contract']
    if context and (row.get('reference') or row.get('proof',{}).get('approved')):
        return C.opaque(context['requirements'],context['universe'],verified=True)
    return {}

def estimated(rows,cpu,context=None):
    normalized=[]
    for n,row in enumerate(rows):
        value=row.get('estimated_cycles',{}).get(cpu)
        cost={} if value is None or context is None else dict(kind='estimated',CPU=cpu,model=context['model'],environment='static model only',workload=context['universe'],metric='estimated cycles',lower=value,upper=value,evidence=context['model'])
        normalized.append(dict(id=str(n),bytes=row['new_size'],contract=contract(row,context),cost=cost))
    keep={int(r['id']) for r in C.frontier(normalized)['front']}
    return [r for n,r in enumerate(rows) if n in keep]

def hybrid(options,cpu,measurements):
    measured=[];unmeasured=[];normalized=[]
    for row in options:
        if not row.get('accepted'):continue
        timing=measurements.get(row['new'],{}).get(cpu)
        if timing is None:unmeasured.append(row);continue
        if timing['source']!='calibrated-PIT-whole-window':raise ValueError('Whole-window calibrated PIT required')
        item=dict(row,measured=timing);measured.append(item)
        # The producer of measurements must explicitly identify comparability.
        signature=timing.get('comparability',{})
        cost=dict(signature,kind='measured',CPU=cpu,lower=timing['cost_low'],upper=timing['cost_high'],evidence=timing.get('evidence',timing['source']))
        normalized.append(dict(id=str(len(measured)-1),bytes=len(bytes.fromhex(row['new'])),contract=contract(row),cost=cost))
    result=C.frontier(normalized);keep={int(r['id']) for r in result['front']}
    return dict(cpu=cpu,frontier=[r for n,r in enumerate(measured) if n in keep],dominated=[r for n,r in enumerate(measured) if n not in keep],unmeasured=unmeasured,witnesses=result['witnesses'],metric='comparable measured intervals, size and SMT/explicit contract coverage',optimum_claim=False)

def points(rows,cost='cycles',tolerance=0):
    normalized=[]
    for n,row in enumerate(rows):
        signature=row.get('cost_contract',{})
        value=row.get(cost)
        # Tolerance widens uncertainty; it never licenses a slower replacement.
        measured=dict(signature,lower=value-tolerance,upper=value+tolerance) if value is not None else {}
        normalized.append(dict(id=str(n),bytes=row['bytes'],contract=contract(row),cost=measured))
    result=C.frontier(normalized);keep={int(r['id']) for r in result['front']}
    return [r for n,r in enumerate(rows) if n in keep]

def install(module,context=None):
    """Patch only the supplied experimental module namespace, not its source."""
    changed=[]
    if hasattr(module,'measured_pareto'):
        module.measured_pareto=hybrid;changed.append('measured_pareto')
    if hasattr(module,'pareto'):
        import inspect
        args=list(inspect.signature(module.pareto).parameters)
        if args[:2]==['rows','cpu']:
            module.pareto=lambda rows,cpu:estimated(rows,cpu,context)
        elif args[:2]==['points','cost']:module.pareto=points
        else:raise ValueError('Unrecognized Pareto API: '+repr(args))
        changed.append('pareto')
    if hasattr(module,'nondominated'):
        module.nondominated=lambda rows,tolerance:points(rows,tolerance=tolerance);changed.append('nondominated')
    if not changed:raise ValueError('No supported Pareto entry point')
    return changed
