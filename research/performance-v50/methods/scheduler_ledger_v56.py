"""Logical state and effective execution are independent accounting dimensions."""
def classify(interval,target):
    if not interval.get('post_commit_debit_qualified'):
        return dict(execution='unknown',logical_state=interval.get('logical_state'),cycles=None)
    cycles=interval['cycles']
    if type(cycles) is not int or cycles<0:raise ValueError('Unqualified debit')
    if not interval.get('effective_context_generation') or not interval.get('context_transfer_coverage'):
        execution='unknown'
    elif interval.get('delivery_class') in ('IRQ','DPC'):
        execution=interval['delivery_class']
    elif interval.get('delivery_class')!='thread':execution='unknown'
    else:execution='target_thread' if interval['effective_context_generation']==target else 'other_thread'
    return dict(execution=execution,logical_state=interval.get('logical_state'),cycles=cycles,
                logical_state_was_not_used_as_execution_identity=True)
