"""New obligation: bind live helper arguments to native API objects and caller frames."""
from v54_common import *
from build_guest_v54 import build

BINDING=r'''
static void binding54(HANDLE process,CONTEXT*c,DWORD site,DWORD phase){
 DWORD index=Q[14];if(index>=64){errors++;return;}DWORD at=1024+index*40,f[11],d[10],s[10],n=0;
 ZeroMemory(f,sizeof(f));ZeroMemory(d,sizeof(d));ZeroMemory(s,sizeof(s));
 if(!ReadProcessMemory(process,(void*)c->Ebp,f,sizeof(f),&n)||n!=sizeof(f)){errors++;return;}
 if(!ReadProcessMemory(process,(void*)f[2],d,sizeof(d),&n)||n!=sizeof(d)){errors++;return;}
 if(!ReadProcessMemory(process,(void*)f[5],s,sizeof(s),&n)||n!=sizeof(s)){errors++;return;}
 DWORD values[23]={phase,site,c->Ebp,f[3],f[6],f[2],f[5],d[0],d[1],d[2],d[3]>>16,s[0],s[1],s[2],s[3]>>16,f[10],f[1],S[90],S[91],S[93],S[94],S[95],0};
 for(DWORD k=0;k<23;k++)Q[at+k]=values[k];
 DWORD frame=c->Ebp;for(DWORD k=0;k<8;k++){DWORD pair[2];if(!ReadProcessMemory(process,(void*)frame,pair,sizeof(pair),&n)||n!=sizeof(pair))break;Q[at+23+k]=pair[1];Q[at+22]++;if(pair[0]<=frame||pair[0]>frame+65536||pair[0]>=0x7fff0000)break;frame=pair[0];}
 Q[14]++;
}
'''

def main():
    text=(ROOT/'DDRAW_native_profile_r2_v54.c').read_text(encoding='utf-8')
    text=text.replace('#include "DDRAW_sites_v54.h"','#include "DDRAW_binding_sites_v54.h"')
    text=text.replace('for(DWORD id=0;id<4;id++)','for(DWORD id=0;id<2;id++)')
    text=text.replace('for(DWORD op=0;op<8;op++)','for(DWORD op=0;op<4;op+=3)')
    start=text.index(' {DWORD w=17,h=13;DDSURFACEDESC d;LPDIRECTDRAWSURFACE source32=0,target24=0;')
    end=text.index(' S[85]=3;DebugBreak();',start)
    text=text[:start]+text[end:]
    old='*stride=pitch;hr=IDirectDrawSurface_Unlock(surface,d.lpSurface);if(hr)errors++;return hr==0;'
    new='*stride=pitch;S[90]=(DWORD)d.lpSurface;S[91]=pitch;S[93]=0;S[95]=(DWORD)surface;hr=IDirectDrawSurface_Unlock(surface,d.lpSurface);if(!hr)S[93]=1;if(hr)errors++;return hr==0;'
    assert text.count(old)==1;text=text.replace(old,new)
    old='DWORD ref=IDirectDrawSurface_AddRef(surface);'
    assert text.count(old)==1;text=text.replace(old,old+'S[94]=ref;')
    old='void WINAPI entry(void)'
    assert text.count(old)==1;text=text.replace(old,BINDING+'\n'+old)
    old='before=reg54(&c,sites54[active][1]);'
    assert text.count(old)==1;text=text.replace(old,old+'binding54(pi.hProcess,&c,sites54[active][0],phase);')
    put(ROOT/'DDRAW_binding_sites_v54.h',b'#define NSITES54 2\nstatic const DWORD sites54[2][3]={{0x1b14a,0,0x03c06b},{0x1b17c,0,0x03c06b}};\n')
    source=ROOT/'DDRAW_native_binding_v54.c';put(source,text.encode())
    emit('native-binding-build.json',build(source,OUT/'native-binding-lab-r1'))
    emit('native-binding-predeclared.json',dict(source_sha256=sha(source),
        obligation='Bind the two existing windows to actual native Blt argument provenance, retained object and caller chain',
        four_native_Blt_calls=True,two_sites=True,maximum_metadata_records=64,record_DWORDs=40,
        metadata_read_only_through_own_child_debugger=True,native_pixel_content_read_only_while_Locked=True,
        no_native_pixel_buffer_read_by_debugger=True,no_native_buffer_protection_changes=True,
        equality_of_numeric_pointer_does_not_prove_post_Unlock_lease=True,
        accepted_instruction_equivalence_and_timing_not_repeated=True,
        same_functional_shapes_reused_for_a_new_binding_obligation=True,
        system_optimization_integrated=False))
    print('Live native argument/caller binding probe built; no native pixel protection or lease bypass',flush=True)

if __name__=='__main__':main()
