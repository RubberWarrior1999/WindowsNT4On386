from v52_common import *
from inspect_installed_boot import FAT16
def main():
    seed=PREV/'StreetChaves486-r1/vm/disk-cas-lab.img';fs=FAT16(seed)
    try:raw=fs.content('/WINNT/SYSTEM32/DDRAW.DLL')
    finally:fs.close()
    digest=hashlib.sha256(raw).hexdigest();probe=read(OUT/'DDRAW-interface486-analysis.json')
    assert digest==probe['provider_sha256']==sha(REF/'consumer-images/ddraw.dll')
    assert probe['IDirectDraw4_HRESULT']=='0x80004002'and not probe['IDirectDraw4_available']
    emit('Street-provider-correspondence.json',dict(passed=True,retained_installed_game_seed=str(seed.relative_to(ROOT)),
      DDRAW_sha256=digest,provider_identical_to_486_probe=True,requested_interface='IDirectDraw4',
      requested_IID=read(OUT/'Street-DirectX-gate-v52.json')['requested_IID'],
      measured_provider_HRESULT='0x80004002',HRESULT_name='E_NOINTERFACE',
      inference='The original failure handler surrounds the IDirectDraw4 cast; the byte-identical installed provider rejects that IID in a real 486 control. This supports the missing-interface explanation of the message.',
      original_game_call_HRESULT_not_directly_observed=True,
      no_conclusion_about_later_DirectSound_DirectInput_or_gameplay=True,
      compatibility_layer_needs_real_IDirectDraw4_not_a_fake_version=True,
      no_qualified_compatibility_layer_installed=True,source_media_not_modified=True))
    print('Installed Street seed and actual 486 probe use byte-identical DDRAW; IDirectDraw4 returns E_NOINTERFACE',flush=True)
if __name__=='__main__':main()
