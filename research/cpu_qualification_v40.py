"""Mandatory clock/CPU qualification; unknown instrumentation is never an OS result."""
import math
FIELDS=('family','hz','multiplier','bus_hz')
def qualify(requested,observed):
    missing=[];mismatch=[]
    for key in FIELDS:
        if observed.get(key) is None:missing.append(key);continue
        same=observed[key]==requested[key] if key=='family' else math.isclose(observed[key],requested[key],rel_tol=1e-7,abs_tol=1)
        if not same:mismatch.append(key)
    if observed.get('hz') is not None and observed.get('multiplier') and observed.get('bus_hz') is not None:
        if not math.isclose(observed['bus_hz']*observed['multiplier'],observed['hz'],rel_tol=1e-7,abs_tol=1):mismatch.append('bus-times-multiplier')
    if observed.get('reset_signature') is None:missing.append('reset_signature')
    elif observed['reset_signature']!=requested['reset_signature']:mismatch.append('reset_signature')
    for field in ['engine_sha256','config_before_sha256','config_after_sha256','clock_artifact_sha256']:
        if not observed.get(field):missing.append(field)
    clock=observed.get('clock',{})
    if not all(clock.get(k) is not None for k in ['PIT_ticks','model_cycles','PIT_hz']):missing.append('PIT-model-calibration')
    elif not clock['PIT_ticks'] or not clock['model_cycles'] or not observed.get('hz'):mismatch.append('invalid-clock-interval')
    else:
        converted=clock['PIT_ticks']*observed['hz']/clock['PIT_hz'];tolerance=max(clock.get('edge_allowance_cycles',250),converted*.02)
        if abs(converted-clock['model_cycles'])>tolerance:mismatch.append('PIT-versus-model')
    status='INVALID' if mismatch else 'UNKNOWN' if missing else 'QUALIFIED'
    return dict(status=status,mismatches=mismatch,unknown=missing,valid_for_requested_profile=status=='QUALIFIED',automatic_CPU_correction=bool(mismatch),historical_evidence_must_be_retained=True)

def inspector_state(result):
    if result.get('inspector_error') or result.get('module_inventory_unknown') or result.get('unreadable') or result.get('loader_transient'):return 'UNKNOWN_INSTRUMENTATION'
    if result.get('observed_bugcheck'):return 'OBSERVED_WINDOWS_FAILURE'
    return 'VALIDATION_PASSED' if result.get('required_tests_passed') is True else 'VALIDATION_PENDING'
