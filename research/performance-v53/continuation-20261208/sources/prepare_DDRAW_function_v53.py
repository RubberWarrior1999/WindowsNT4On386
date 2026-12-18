"""Whole native DDRAW function on bounded owned rasters; no new API support assumed."""
from v53_common import *
from build_guest_v53 import build

CHILD=r'''
typedef HRESULT(WINAPI*BLIT53)(BITMAPINFO*,void*,RECT*,BITMAPINFO*,void*,RECT*,DWORD,DWORD,DWORD);
static BYTE extra_old53[3]={0x6b,0xc0,3},extra_new53[3]={0x8d,4,0x40};
static BOOL extra53(DWORD arm){BYTE*where=(BYTE*)(module53+0x1b14a);DWORD previous,ignored;if(!VirtualProtect(where,3,PAGE_EXECUTE_READWRITE,&previous))return FALSE;const BYTE*data=arm==2?extra_new53:extra_old53;for(DWORD n=0;n<3;n++)where[n]=data[n];BOOL ok=FlushInstructionCache(GetCurrentProcess(),where,3);return VirtualProtect(where,3,previous,&ignored)&&ok;}
static BOOL reset_owned53(BYTE*memory,DWORD size,DWORD pitch,DWORD w,DWORD h){for(DWORD i=0;i<size;i++)memory[i]=0xa5;for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w*3;x++)memory[y*pitch+x]=(BYTE)(x*13+y*29+7);for(DWORD i=0;i<size;i++)before53[i]=expected53[i]=memory[i];for(DWORD y=2;y<h-1;y++)for(DWORD x=2;x<w-1;x++)for(DWORD b=0;b<3;b++)expected53[y*pitch+x*3+b]=before53[(y-1)*pitch+(x-1)*3+b];return TRUE;}
static DWORD check_owned53(BYTE*memory,DWORD size,DWORD slot,DWORD*hash){DWORD bad=0;*hash=2166136261U;for(DWORD i=0;i<size;i++){BYTE b=memory[i];P[slot][i]=b;if(b!=expected53[i])bad++;*hash=(*hash^b)*16777619U;}return bad;}
static BOOL attest_extra53(void){DWORD p=note53(21,case53,arm53,module53+0x1b14a,0,0,0,0);BYTE*data=(BYTE*)(module53+0x1b14a);for(DWORD k=0;k<3;k++){((BYTE*)&J[p+24])[k]=data[k];if(data[k]!=(arm53==2?extra_new53[k]:extra_old53[k]))errors++;}return TRUE;}
static void WINAPI child53(void){HANDLE mapping=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!mapping)ExitProcess(0x53dd0001);S=(volatile DWORD*)MapViewOfFileEx(mapping,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x53dd0002);S[1]=5350;J[0]=0x53ddda7a;save53();SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
 HMODULE module=LoadLibraryA("DDRAW.DLL");if(!module){errors++;goto done;}module53=(DWORD)module;size53=((IMAGE_NT_HEADERS*)((BYTE*)module+((IMAGE_DOS_HEADER*)module)->e_lfanew))->OptionalHeader.SizeOfImage;base53=module53+0x1b17c;J[4]=module53;J[5]=base53;J[6]=size53;S[98]=size53;
 for(DWORD k=0;k<5;k++)if(((BYTE*)base53)[k]!=old53[k])errors++;
 for(DWORD k=0;k<3;k++)if(((BYTE*)(module53+0x1b14a))[k]!=extra_old53[k])errors++;
 if(errors)goto done;
 BLIT53 blit=(BLIT53)(module53+0x1b00c);
 for(case53=0;case53<4;case53++){
  DWORD w=case53==3?65:17+case53*24,h=case53==3?65:13+case53*4;
  DWORD pitch=(w*3+3)&~3U,size=(pitch*h+4095)&~4095U;
  BYTE*owned=(BYTE*)VirtualAlloc(0,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
  if(!owned||size>16384){errors++;continue;}
  BITMAPINFO bitmap;ZeroMemory(&bitmap,sizeof(bitmap));bitmap.bmiHeader.biSize=40;bitmap.bmiHeader.biWidth=w;bitmap.bmiHeader.biHeight=h;bitmap.bmiHeader.biPlanes=1;bitmap.bmiHeader.biBitCount=24;bitmap.bmiHeader.biCompression=BI_RGB;bitmap.bmiHeader.biSizeImage=pitch*h;
  note53(22,case53,(DWORD)owned,pitch,size,w,h,sizeof(bitmap.bmiHeader));
  if(case53<3)for(arm53=0;arm53<3;arm53++){
   if(!bytes53(arm53?new53:old53,5)||!extra53(arm53)){errors++;continue;}
   attest_extra53();reset_owned53(owned,size,pitch,w,h);RECT sr={1,1,w-2,h-2},dr={2,2,w-1,h-1};
   S[82]=base53;S[83]=case53;S[84]=arm53;S[86]=S[87]=0;S[85]=1;DebugBreak();
   SetLastError(0x53535353);HRESULT hr=blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY);
   DWORD last=GetLastError(),finished=S[85],hash=0,bad=check_owned53(owned,size,case53*3+arm53,&hash);
   DWORD p=note53(3,case53,arm53,hr,last,hash,bad,S[87]);J[p+8]=S[86];J[p+9]=size;
   if(hr||bad||finished||S[86]!=1||S[87]!=2)errors++;save53();
  }
  if(case53==3)for(DWORD fault=0;fault<2;fault++)for(DWORD arm=0;arm<2;arm++){
   case53=100+fault;arm53=arm?2:0;
   if(!bytes53(arm53?new53:old53,5)||!extra53(arm53)){errors++;continue;}
   attest_extra53();reset_owned53(owned,size,pitch,w,h);DWORD page=(DWORD)owned+4096,previous;
   BOOL ok=VirtualProtect((void*)page,4096,fault?(PAGE_READWRITE|PAGE_GUARD):PAGE_NOACCESS,&previous);
   note53(7,case53,arm53,ok,previous,GetLastError(),page,0);if(!ok){errors++;continue;}
   S[82]=base53;S[83]=case53;S[84]=arm53;S[88]=0;S[90]=page;S[91]=previous;S[85]=3;DebugBreak();
   RECT sr={1,1,w-2,h-2},dr={2,2,w-1,h-1};SetLastError(0x53535353);
   HRESULT hr=blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY);
   DWORD last=GetLastError(),finished=S[85],ignored,hash=0;VirtualProtect((void*)page,4096,previous,&ignored);
   DWORD bad=check_owned53(owned,size,9+fault*2+arm,&hash);DWORD p=note53(6,case53,arm53,hr,last,S[88],bad,hash);J[p+8]=finished;
   if(hr||bad||S[88]!=1||finished)errors++;save53();
  }
  case53=case53>=100?3:case53;
  note53(23,case53,(DWORD)owned,size,0,0,0,0);if(!VirtualFree(owned,0,MEM_RELEASE))errors++;
 }
 bytes53(old53,5);extra53(0);if(!file53("C:\\V53DPX.BIN",P,sizeof(P)))errors++;
 done:J[3]=0x53ddd00d;save53();S[96]=errors;S[97]=records;S[1]=5390;ExitProcess(errors);
}
'''

def main():
    parent=ROOT/'DDRAW_external_debug_v53.c'
    text=parent.read_text(encoding='utf-8')
    header=text[:text.index('static void WINAPI child53(void)')]
    header=header.replace('P[12][16384]','P[16][16384]')
    controller=text[text.index('static BOOL has53('):]
    output=ROOT/'DDRAW_function_debug_v53.c'
    assert not output.exists()
    put(output,(header+CHILD+'\n'+controller).encode())
    emit('DDRAW-function-debug-build.json',build(output,OUT/'DDRAW-function-debug-lab-r1'))
    emit('DDRAW-function-debug-predeclared.json',dict(source_sha256=sha(output),
        call='Preserved DDRAW.DLL internal stdcall function RVA 0x1B00C, nine typed arguments',
        signature_basis=sha(OUT/'DDRAW-buffer-provenance-static-r1.json'),
        scope='Component function only; not a new supported public DirectDraw interface',
        original_provider_owned_API_results_preserved=True,
        arms=['original','existing 1B17C candidate','new 1B14A plus 1B17C candidate'],
        candidate_windows=['1B14A: IMUL EAX,EAX,3 -> LEA EAX,[EAX+EAX*2]','1B17C: inherited candidate'],
        normal_dimensions=[[17,13],[41,17],[65,21]],normal_calls=9,
        exception_dimensions=[65,65],exception_calls=4,
        exception_types=['PAGE_NOACCESS','PAGE_GUARD'],
        protected_page='Second complete page of a live VirtualAlloc-owned raster; no allocator metadata',
        ownership='Single child and thread; no aliases outside this diagnostic; freed after all calls',
        byte_oracle='Entire rounded allocation, including padding and unused tail',
        expected_breakpoints=9,expected_single_steps=18,expected_faults=4,
        native_DDRAW_SEH_and_system_file_unchanged=True,system_integration=False,
        API_level_timing_not_claimed=True))
    print('Three-arm full-function owned-raster diagnostic built',flush=True)

if __name__=='__main__':main()
