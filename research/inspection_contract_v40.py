"""An unavailable observation is not zero, a guest fault, or a pass."""
def classify(snapshot):
    unknown=[k for k in ('uninitialized_module_list','absent_page','loader_transient','inspector_error','module_inventory_unknown') if snapshot.get(k)]
    bugcheck=snapshot.get('bugcheck_evidence',{})
    observed=bugcheck.get('independently_attested') is True and bool(bugcheck.get('artifact_sha256')) and bugcheck.get('code',0)!=0
    return dict(instrumentation='UNKNOWN' if unknown else 'OBSERVED',unknown_reasons=unknown,Windows='OBSERVED_FAILURE' if observed else 'NOT_DETERMINED' if unknown else 'NO_FAILURE_OBSERVED',validation_passed=not unknown and not observed and snapshot.get('required_tests_passed') is True,zero_fill_allowed=False,guest_fault_in_allowed=False)

def regression():
    for key in ('uninitialized_module_list','absent_page','loader_transient','inspector_error','module_inventory_unknown'):
        r=classify({key:True,'required_tests_passed':True});assert not r['validation_passed'] and r['Windows']=='NOT_DETERMINED'
    r=classify(dict(inspector_error=True,bugcheck_evidence=dict(independently_attested=True,artifact_sha256='a'*64,code=0x1e)))
    assert r['Windows']=='OBSERVED_FAILURE' and r['instrumentation']=='UNKNOWN'
    assert classify(dict(required_tests_passed=True))['validation_passed']
    assert not classify({})['validation_passed']
    return True

if __name__=='__main__':regression();print('Inspector / Windows independent-state regression passed')
