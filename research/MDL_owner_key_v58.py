"""Fail-closed correlation key for the new schema only; no legacy promotion."""
def owner_key(event):
    d=event.get('owner_identity58',{});key=d.get('identity',[]);raw=d.get('raw',[]);legacy=event.get('identity',[])
    if d.get('schema')!='NT4-owner-58'or len(key)!=9 or len(raw)!=16 or len(legacy)!=9:return None,'malformed_schema'
    if key[-1]not in [0,1]:return None,'malformed_status'
    if not key[-1]:return None,'unqualified_owner_reason_'+str(d.get('reason'))
    if event.get('cpl')not in [0,3]:return None,'unsupported_privilege'
    needed=0xffff if event['cpl']==3 else 0x3fff
    if d.get('reason')!=0 or d.get('read_mask',0)&needed!=needed:return None,'malformed_qualification'
    expected=[raw[0],raw[7],raw[5],raw[6],raw[10],raw[11],raw[12],raw[13],1]
    if key!=expected or d.get('APC_process')!=raw[2]or d.get('APC_PID')!=raw[4]:return None,'malformed_key_provenance'
    if min(raw[0],raw[2],raw[7])<0x80000000 or raw[1]&255!=6 or raw[3]&255!=3 or raw[8]&255!=3:return None,'malformed_object_gates'
    if not raw[4]or not raw[5]or not raw[6]or raw[9]!=raw[5]:return None,'malformed_CID_PID_gates'
    pb=raw[10]|raw[11]<<32;tb=raw[12]|raw[13]<<32
    if not pb or tb<pb:return None,'malformed_birth_gates'
    if event['cpl']==3 and raw[14:16]!=raw[5:7]:return None,'malformed_TEB_gates'
    if raw[2]!=raw[7]and raw[4]==raw[5]:return None,'ambiguous_distinct_processes_same_PID'
    if legacy[-1]:
        if legacy!=key or d.get('legacy_relation')!=1:return None,'qualified_legacy_owner_conflict'
    elif d.get('legacy_relation')!=2:return None,'malformed_legacy_relation'
    return tuple(key),'qualified_same_process'if raw[2]==raw[7]else'qualified_attached_process'
