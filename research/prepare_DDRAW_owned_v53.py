"""Probe NT4's DDSD_LPSURFACE support using bounded, caller-owned memory."""
from v53_common import *
from build_guest_v53 import build

def main():
    source = ROOT/'DDRAW_external_debug_v53.c'
    text = source.read_text(encoding='utf-8')
    old = 'description53(&d,w,h);hr=IDirectDraw_CreateSurface(dd,&d,&surface,0);'
    new = '''description53(&d,w,h);
  DWORD owned_pitch=(w*3+3)&~3U,owned_size=(owned_pitch*h+4095)&~4095U;
  void*owned=VirtualAlloc(0,owned_size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
  if(!owned){note53(15,case53,0,GetLastError(),owned_size,0,0,0);errors++;continue;}
  d.dwFlags|=DDSD_LPSURFACE|DDSD_PITCH;d.lpSurface=owned;d.lPitch=owned_pitch;
  hr=IDirectDraw_CreateSurface(dd,&d,&surface,0);
  note53(15,case53,hr,(DWORD)owned,owned_pitch,owned_size,d.dwFlags,0);
  if(FAILED(hr)){VirtualFree(owned,0,MEM_RELEASE);errors++;continue;}
  DDSURFACEDESC verified;ZeroMemory(&verified,sizeof(verified));verified.dwSize=sizeof(verified);
  HRESULT locked=IDirectDrawSurface_Lock(surface,0,&verified,DDLOCK_WAIT,0);
  BOOL identical=SUCCEEDED(locked)&&verified.lpSurface==owned&&verified.lPitch==(LONG)owned_pitch;
  note53(16,case53,locked,(DWORD)verified.lpSurface,verified.lPitch,identical,0,0);
  if(SUCCEEDED(locked))IDirectDrawSurface_Unlock(surface,verified.lpSurface);
  if(!identical){IDirectDrawSurface_Release(surface);VirtualFree(owned,0,MEM_RELEASE);errors++;continue;}
'''
    assert text.count(old)==1
    text=text.replace(old,new)
    old='case53=case53>=100?3:case53;IDirectDrawSurface_Release(surface);'
    new='case53=case53>=100?3:case53;DWORD released=IDirectDrawSurface_Release(surface);note53(17,case53,released,(DWORD)owned,owned_size,0,0,0);if(released||!VirtualFree(owned,0,MEM_RELEASE))errors++;'
    assert text.count(old)==1
    text=text.replace(old,new)
    output=ROOT/'DDRAW_owned_debug_v53.c'
    assert not output.exists()
    put(output,text.encode())
    emit('DDRAW-owned-debug-build.json',build(output,OUT/'DDRAW-owned-debug-lab-r1'))
    emit('DDRAW-owned-debug-predeclared.json',dict(
        source_sha256=sha(output),reference_source_sha256=sha(source),
        question='Does this preserved NT4 provider accept caller-owned surface memory and preserve its pointer/pitch?',
        support_on_this_NT4_version_not_assumed=True,
        API_reference='https://learn.microsoft.com/en-us/previous-versions/ms783272(v=vs.85)',
        allocation='VirtualAlloc MEM_RESERVE|MEM_COMMIT PAGE_READWRITE; rounded to complete pages',
        allocation_owner='Single diagnostic child; held until surface Release returns zero',
        surface_pointer_and_pitch_must_match=True,
        memory_faults_only_inside_live_owned_pixel_payload=True,
        no_heap_metadata_protected=True,
        own_child_native_debugger_only=True,
        no_system_file_modified=True,system_integration=False,
        normal_pairs=3,recovery_pairs=2,mandatory_faults_per_pair=1,
        earlier_failure_error_87_preserved=True,
        running_as_separate_authorized_profile='Performance-R53'))
    print('Owned-memory provider probe built; availability remains an experimental question',flush=True)

if __name__=='__main__':main()
