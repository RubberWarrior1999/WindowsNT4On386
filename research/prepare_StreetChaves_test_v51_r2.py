from v51_common import *
def main():
    source=(ROOT/'StreetChaves_test_v51.c').read_text().replace('PSETUP_FILE_CALLBACK_A','PSP_FILE_CALLBACK_A')
    needle='static BOOL CALLBACK enumerate51'
    helper='static int contains51(const char*s,const char*w){DWORD i,k;for(i=0;s[i];i++){for(k=0;w[k];k++){char c=s[i+k];if(c>=97&&c<=122)c-=32;if(!c||c!=w[k])break;}if(!w[k])return 1;}return 0;}\n'
    source=source.replace(needle,helper+needle)
    source=source.replace('J[8]=lstrcmpA(cls,"#32770")!=0;',
        'J[8]=lstrcmpA(cls,"#32770")!=0&&contains51(title,"CHAVES")&&!contains51(cls,"MESSAGE")&&!contains51(cls,"EXCEPT");')
    put(ROOT/'StreetChaves_test_v51_r2.c',source.encode())
    payload=read(OUT/'StreetChaves-payload.json')
    emit('StreetChaves-functional-protocol.json',dict(source_sha256=sha(ROOT/'StreetChaves_test_v51_r2.c'),
        cabinet_sha256=payload['cabinet_sha256'],source_original_game_SHA256=payload['source_application_sha256'],
        install_drive_from_GetWindowsDirectoryA=True,CAB_path_from_GetSystemDirectoryA=True,
        private_guest_free_required_bytes=70_000_000,expanded_asset_bytes=50_116_403,payload_members=355,
        input_only_to_owned_visible_non_error_CHAVES_window=True,
        input_keys=['5 credits','1 start','Z selection/attack','X attack','right movement'],
        maximum_frame_captures=4,capture_dimensions=[320,240],host_desktop_or_user_input_not_used=True,
        original_game_or_protection_not_modified=True,no_downloads=True,
        scope='Baseline functional compatibility and captured stages; not FPS, system patch admission or global NT4 speed',
        r1_compile_typedef_error_retained=str(OUT/'StreetChaves-lab-r1/compile.txt'),
        r2_build_attempt_missing_source_error_retained=str(OUT/'StreetChaves-lab-r2/compile.txt'),
        canonical_build_directory='StreetChaves-lab-r3'))
    print('Original-game functional probe prepared; compile with StreetChaves-lab-r3',flush=True)
if __name__=='__main__':main()
