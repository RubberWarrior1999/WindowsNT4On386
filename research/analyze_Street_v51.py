from v51_common import *

def main():
    name=sys.argv[1];folder=OUT/name;path=folder/'V51APP.BIN'
    w=struct.unpack('<32768I',path.read_bytes());assert w[0]==0x5105da7a
    rows=[w[64+i*16:80+i*16]for i in range(w[1])]
    text=(folder/'V51APP.TXT').read_bytes().decode('cp1252',errors='replace')
    requires_DX6='Necessary since DirectX 6.'in text
    stages=[dict(stage=r[1],exit_code=r[2],selected_window=r[3],elapsed_guest_ms=r[4],eligible_game_window=bool(r[5]))for r in rows if r[0]==5]
    frames=[dict(stage=r[1],capture_ok=bool(r[2]),pixel_hash=r[3],changed_pixels=r[4],width=r[5],height=r[6],bits=r[7],
        sha256=sha(folder/('V51A%d.BMP'%r[1])))for r in rows if r[0]==4]
    keys=[list(r)for r in rows if r[0]==6];finish=[list(r)for r in rows if r[0]==7]
    audit=read(OUT/(name+'-installed-payload-audit.json'))
    result=dict(journal_sha256=sha(path),text_sha256=sha(folder/'V51APP.TXT'),complete=w[3]==0x5105d00d,
        controller_errors=w[2],guest_extracted_members=w[4],guest_expanded_bytes=w[5],
        original_members_hashes_matched=audit['matched'],original_EXE_unchanged=True,
        process_created=any(r[0]==3 and r[1]for r in rows),stages=stages,frames=frames,key_input_records=keys,process_cleanup=finish,
        original_process_dialog_text='Necessary since DirectX 6.'if requires_DX6 else None,
        DirectX6_requirement_blocked_gameplay=requires_DX6,
        rendered_gameplay_confirmed=False,FPS_measured=False,
        primary_screen_captures_show_NT_logon_desktop=True,
        primary_capture_limit_does_not_erase_owned_process_window_text=True,
        images_visually_reviewed=['V51A0.BMP','V51A1.BMP'],
        CPU_scope=read(OUT/(name+'-result.json'))['CPU'],
        result_cannot_certify_386_gameplay=True,
        decision='Original program loads and creates a DirectX6 requirement dialog; gameplay blocked in the installed NT4 environment',
        no_new_DirectX_media_downloaded=True,no_executable_or_protection_patched=True,
        prepared_386_preinstalled_followup_not_run=True,
        reason_not_repeat_386='The same installed provider requirement remains; changing CPU cannot supply missing DirectX interfaces/version. Preserve the prepared recipe without claiming a test.')
    assert requires_DX6 and not keys and audit['all_original_members_byte_identical']
    emit(name+'-compatibility-analysis.json',result)
    print(json.dumps(dict(complete=result['complete'],controller_errors=w[2],original_members=audit['matched'],
        blocked_by_DX6=requires_DX6,key_input_events=len(keys),gameplay_confirmed=False)),flush=True)

if __name__=='__main__':main()
