"""Join only common markers and retain quantization, rollover and clock jumps."""
import struct
FILETIME_EPOCH_MS=11644473600000

def get_tick_count(legacy_low,multiplier):
    return ((legacy_low*multiplier)>>24)&0xffffffff

def decode_record(raw):
    if len(raw)!=96:raise ValueError('Incomplete native clock record')
    fields=list(struct.unpack('<24I',raw))
    if fields[0]!=0x4d363556 or fields[1]!=56 or fields[23]!=0x21444e45:raise ValueError('Invalid marker record')
    return fields

def join(point,record,clock_point,js_before,js_after):
    if point['record'][:16]!=record[:16]:raise ValueError('Marker identity/pre-snapshot mismatch')
    if js_before['phase_id']!=record[2] or js_after['phase_id']!=record[2]:raise ValueError('Mixed phase ids')
    date=record[5]|(record[6]<<32)
    if date!=js_before['Date']:raise ValueError('JScript pre-launch Date mismatch')
    shared=clock_point['shared'];ok=clock_point['reads_ok']
    shared_ft=(shared[2]|(shared[3]<<32)) if ok[1] else None
    before=record[8]|(record[9]<<32);after=record[17]|(record[18]<<32)
    monotonic=before<=after and js_before['Date']<=js_after['Date']
    bounded=monotonic and shared_ft is not None and before<=shared_ft<=after
    shared_ms=(shared_ft//10000-FILETIME_EPOCH_MS) if shared_ft is not None else None
    Date_bounded=monotonic and shared_ms is not None and js_before['Date']<=shared_ms<=js_after['Date']
    value=get_tick_count(shared[6],shared[7]) if ok[3] and ok[4] else None
    # 32-bit modular order is only admitted for a marker shorter than half a wrap.
    tick_span=(record[16]-record[7])&0xffffffff
    tick_bounded=value is not None and tick_span<0x80000000 and ((value-record[7])&0xffffffff)<=tick_span
    return dict(phase_id=record[2],PID=record[3],TID=record[4],CR3=point['CR3'],
        observer_iteration=point['iteration'],raw_tsc_before_marker_opcode=point['raw_tsc'],
        pre_launch_Date_ms=date,post_return_Date_ms=js_after['Date'],
        native_FILETIME_bracket=[before,after],shared_SystemTime=shared_ft,
        shared_SystemTime_inside_native_bracket=bounded,
        shared_SystemTime_epoch_ms=shared_ms,FILETIME_inside_JScript_Date_bracket=Date_bounded,
        InterruptTime=(shared[0]|(shared[1]<<32)) if ok[0] else None,
        shared_GetTickCount_formula_value=value,GetTickCount_bracket_mod32=[record[7],record[16]],
        shared_GetTickCount_inside_native_bracket=tick_bounded,
        QPC_before=record[10]|(record[11]<<32),QPC_after=record[19]|(record[20]<<32),
        QPC_frequency=record[12]|(record[13]<<32),QPC_API_success=bool(record[14] and record[15]),
        FILETIME_and_Date_monotonic_inside_bracket=monotonic,
        Date_is_not_marker_instant=True,marker_launch_and_API_overhead_included_in_bounds=True,
        wall_CPU_or_continuous_scheduler_equivalence=False,clock_alignment_observation_accepted=bounded and tick_bounded and Date_bounded,
        rollover_requires_epoch_or_less_than_half_wrap_bracket=True)
