#define COBJMACROS
#define DIRECTDRAW_VERSION 0x0300
#include <windows.h>
#include <ddraw.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef HRESULT(WINAPI*CREATE)(GUID*,LPDIRECTDRAW*,IUnknown*);
static DWORD J[16384],records,errors,arm53,case53,mode53,steps53,bps53,base53,module53,size53;
static DWORD initial53[9],faults53;static BYTE before53[16384],expected53[16384],P[16][16384];
static volatile DWORD*S;static void*protected53;static DWORD restore53;
static BYTE old53[5]={0x6b,0xc0,3,3,0xf2},new53[5]={0x8d,4,0x40,3,0xf2};
static DWORD note53(DWORD kind,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){DWORD p=64+records*48;if(p+48>=16384){errors++;return 0;}J[p]=kind;J[p+1]=a;J[p+2]=b;J[p+3]=c;J[p+4]=d;J[p+5]=e;J[p+6]=f;J[p+7]=g;records++;S[10]=records;return p;}
static BOOL file53(const char*name,const void*data,DWORD bytes){DWORD n=0;HANDLE h=CreateFileA(name,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,data,bytes,&n,0);ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok&&n==bytes;}
static void save53(void){J[1]=records;J[2]=errors;if(!file53("C:\\V53DD.BIN",J,sizeof(J)))errors++;}
static void context53(CONTEXT*c,DWORD*out){out[0]=c->Eax;out[1]=c->Ecx;out[2]=c->Edx;out[3]=c->Ebx;out[4]=c->Esp;out[5]=c->Ebp;out[6]=c->Esi;out[7]=c->Edi;out[8]=c->EFlags;}
static BOOL bytes53(const BYTE*data,DWORD n){DWORD previous,ignored;if(!VirtualProtect((void*)base53,n,PAGE_EXECUTE_READWRITE,&previous))return FALSE;for(DWORD k=0;k<n;k++)((BYTE*)base53)[k]=data[k];BOOL a=FlushInstructionCache(GetCurrentProcess(),(void*)base53,n);BOOL b=VirtualProtect((void*)base53,n,previous,&ignored);return a&&b;}
static LONG WINAPI filter53(EXCEPTION_POINTERS*ep){CONTEXT*c=ep->ContextRecord;EXCEPTION_RECORD*r=ep->ExceptionRecord;DWORD values[9];
 if(mode53==1&&r->ExceptionCode==EXCEPTION_BREAKPOINT&&(DWORD)r->ExceptionAddress==base53){bps53++;context53(c,initial53);DWORD p=note53(1,case53,arm53,c->Eip,r->ExceptionCode,(DWORD)r->ExceptionAddress,0,0);for(DWORD k=0;k<9;k++)J[p+8+k]=initial53[k];BYTE first=arm53?new53[0]:old53[0];if(!bytes53(&first,1)){errors++;return EXCEPTION_CONTINUE_SEARCH;}c->Eip=base53;c->EFlags|=0x100;mode53=2;return EXCEPTION_CONTINUE_EXECUTION;}
 if(mode53==2&&r->ExceptionCode==EXCEPTION_SINGLE_STEP){context53(c,values);DWORD end=base53+(steps53?5:3);DWORD p=note53(2,case53,arm53,steps53,c->Eip,end,r->ExceptionCode,0);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];if(c->Eip!=end){errors++;mode53=0;c->EFlags&=~0x100;return EXCEPTION_CONTINUE_EXECUTION;}steps53++;if(c->Eip==base53+5){if(c->Eax!=initial53[0]*3||c->Esi!=initial53[6]+initial53[2])errors++;for(DWORD k=1;k<8;k++)if(k!=6&&values[k]!=initial53[k])errors++;c->EFlags&=~0x100;mode53=0;}else c->EFlags|=0x100;return EXCEPTION_CONTINUE_EXECUTION;}
 if(mode53==3&&(r->ExceptionCode==EXCEPTION_ACCESS_VIOLATION||r->ExceptionCode==EXCEPTION_GUARD_PAGE)){DWORD p=note53(5,case53,arm53,r->ExceptionCode,c->Eip,r->NumberParameters,r->NumberParameters>0?r->ExceptionInformation[0]:0,r->NumberParameters>1?r->ExceptionInformation[1]:0);context53(c,values);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];J[p+17]=c->Eip;J[p+18]=r->ExceptionCode;J[p+19]=r->ExceptionFlags;J[p+20]=r->NumberParameters>0?r->ExceptionInformation[0]:0;J[p+21]=r->NumberParameters>1?r->ExceptionInformation[1]:0;DWORD ignored;if(!VirtualProtect(protected53,1,restore53,&ignored)){errors++;return EXCEPTION_CONTINUE_SEARCH;}faults53++;mode53=0;return EXCEPTION_CONTINUE_EXECUTION;}
 note53(9,case53,arm53,r->ExceptionCode,c->Eip,c->EFlags,mode53,0);errors++;save53();return EXCEPTION_CONTINUE_SEARCH;
}
static BOOL fill53(LPDIRECTDRAWSURFACE surface,DWORD w,DWORD h,DDSURFACEDESC*out){ZeroMemory(out,sizeof(*out));out->dwSize=sizeof(*out);HRESULT hr=IDirectDrawSurface_Lock(surface,0,out,DDLOCK_WAIT,0);if(FAILED(hr))return FALSE;for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w*3;x++){BYTE v=(BYTE)(x*13+y*29+7);((BYTE*)out->lpSurface)[y*out->lPitch+x]=v;before53[y*w*3+x]=expected53[y*w*3+x]=v;}IDirectDrawSurface_Unlock(surface,out->lpSurface);return TRUE;}
static DWORD check53(LPDIRECTDRAWSURFACE surface,DWORD w,DWORD h,DWORD slot,DWORD*hash){DDSURFACEDESC d;ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);HRESULT hr=IDirectDrawSurface_Lock(surface,0,&d,DDLOCK_WAIT,0);if(FAILED(hr)){errors++;return 0xffffffff;}DWORD bad=0;*hash=2166136261U;for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w*3;x++){BYTE v=((BYTE*)d.lpSurface)[y*d.lPitch+x];P[slot][y*w*3+x]=v;*hash=(*hash^v)*16777619U;if(v!=expected53[y*w*3+x])bad++;}IDirectDrawSurface_Unlock(surface,d.lpSurface);return bad;}
static void description53(DDSURFACEDESC*d,DWORD w,DWORD h){ZeroMemory(d,sizeof(*d));d->dwSize=sizeof(*d);d->dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT|DDSD_PIXELFORMAT;d->dwWidth=w;d->dwHeight=h;d->ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_SYSTEMMEMORY;d->ddpfPixelFormat.dwSize=sizeof(d->ddpfPixelFormat);d->ddpfPixelFormat.dwFlags=DDPF_RGB;d->ddpfPixelFormat.dwRGBBitCount=24;d->ddpfPixelFormat.dwRBitMask=0xff0000;d->ddpfPixelFormat.dwGBitMask=0xff00;d->ddpfPixelFormat.dwBBitMask=0xff;}
static void expected_blit53(DWORD w,DWORD h){for(DWORD y=2;y<h-1;y++)for(DWORD x=2;x<w-1;x++)for(DWORD b=0;b<3;b++)expected53[(y*w+x)*3+b]=before53[((y-1)*w+x-1)*3+b];}

typedef HRESULT(WINAPI*BLIT53)(BITMAPINFO*,void*,RECT*,BITMAPINFO*,void*,RECT*,DWORD,DWORD,DWORD);
static BYTE extra_old53[3]={0x6b,0xc0,3},extra_new53[3]={0x8d,4,0x40};
static BOOL extra53(DWORD arm){BYTE*where=(BYTE*)(module53+0x1b14a);DWORD previous,ignored;if(!VirtualProtect(where,3,PAGE_EXECUTE_READWRITE,&previous))return FALSE;const BYTE*data=arm==2?extra_new53:extra_old53;for(DWORD n=0;n<3;n++)where[n]=data[n];BOOL ok=FlushInstructionCache(GetCurrentProcess(),where,3);return VirtualProtect(where,3,previous,&ignored)&&ok;}
static BOOL reset_owned53(BYTE*memory,DWORD size,DWORD pitch,DWORD w,DWORD h){for(DWORD i=0;i<size;i++)memory[i]=0xa5;for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w*3;x++)memory[y*pitch+x]=(BYTE)(x*13+y*29+7);for(DWORD i=0;i<size;i++)before53[i]=expected53[i]=memory[i];for(DWORD y=2;y<h-1;y++)for(DWORD x=2;x<w-1;x++)for(DWORD b=0;b<3;b++)expected53[y*pitch+x*3+b]=before53[(y-1)*pitch+(x-1)*3+b];return TRUE;}
static DWORD check_owned53(BYTE*memory,DWORD size,DWORD slot,DWORD*hash){DWORD bad=0;*hash=2166136261U;for(DWORD i=0;i<size;i++){BYTE b=memory[i];P[slot][i]=b;if(b!=expected53[i])bad++;*hash=(*hash^b)*16777619U;}return bad;}
static BOOL attest_extra53(void){DWORD p=note53(21,case53,arm53,module53+0x1b14a,0,0,0,0);BYTE*data=(BYTE*)(module53+0x1b14a);for(DWORD k=0;k<3;k++){((BYTE*)&J[p+24])[k]=data[k];if(data[k]!=(arm53==2?extra_new53[k]:extra_old53[k]))errors++;}return TRUE;}

static DWORD T53[32768],samples53;
static void timing53(BLIT53 blit){
 LARGE_INTEGER frequency;BOOL clock=QueryPerformanceFrequency(&frequency);
 T53[0]=0x5354da7a;T53[4]=frequency.LowPart;T53[5]=frequency.HighPart;
 if(!clock||frequency.HighPart||frequency.LowPart!=1193182){errors++;return;}
 DWORD lengths[3]={64,256,1024};
 for(DWORD dim=0;dim<2;dim++){
  DWORD w=dim?17:4,h=dim?13:4,pitch=(w*3+3)&~3U,size=(pitch*h+4095)&~4095U;
  BYTE*owned=(BYTE*)VirtualAlloc(0,size,MEM_RESERVE|MEM_COMMIT,PAGE_READWRITE);
  if(!owned){errors++;continue;}
  BITMAPINFO bitmap;ZeroMemory(&bitmap,sizeof(bitmap));bitmap.bmiHeader.biSize=40;bitmap.bmiHeader.biWidth=w;bitmap.bmiHeader.biHeight=h;bitmap.bmiHeader.biPlanes=1;bitmap.bmiHeader.biBitCount=24;bitmap.bmiHeader.biSizeImage=pitch*h;
  RECT sr={1,1,w-2,h-2},dr={2,2,w-1,h-1};
  for(DWORD length=0;length<3;length++)for(DWORD pair=0;pair<3;pair++)for(DWORD order=0;order<2;order++)for(DWORD group=0;group<4;group++)for(DWORD phase=0;phase<4;phase++){
   DWORD n=lengths[length],arm=pair==0?((((phase^(phase>>1))&1)^order)?2:0):pair==1?0:2;
   if(!bytes53(arm?new53:old53,5)||!extra53(arm)){errors++;continue;}
   reset_owned53(owned,size,pitch,w,h);
   for(DWORD warm=0;warm<16;warm++)if(blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY))errors++;
   reset_owned53(owned,size,pitch,w,h);
   // Closed-form independent oracle for n overlapping diagonal copies. Padding stays 0xA5.
   for(DWORD y=2;y<h-1;y++)for(DWORD x=2;x<w-1;x++){
    DWORD k=x-1;if(y-1<k)k=y-1;if(n<k)k=n;
    for(DWORD b=0;b<3;b++)expected53[y*pitch+x*3+b]=before53[(y-k)*pitch+(x-k)*3+b];
   }
   DWORD code14=*(BYTE*)(module53+0x1b14a)|((DWORD)*(BYTE*)(module53+0x1b14b)<<8)|((DWORD)*(BYTE*)(module53+0x1b14c)<<16);
   DWORD code17=*(BYTE*)(module53+0x1b17c)|((DWORD)*(BYTE*)(module53+0x1b17d)<<8)|((DWORD)*(BYTE*)(module53+0x1b17e)<<16);
   DWORD wanted=arm?0x40048d:0x03c06b;if(code14!=wanted||code17!=wanted)errors++;
   LARGE_INTEGER begin,end,delta;DWORD call_errors=0;BOOL started=QueryPerformanceCounter(&begin);
   for(DWORD i=0;i<n;i++)call_errors|=blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY);
   BOOL stopped=QueryPerformanceCounter(&end);delta.QuadPart=end.QuadPart-begin.QuadPart;
   DWORD hash=0,bad=check_owned53(owned,size,15,&hash);
   DWORD at=64+samples53*32;if(at+32>32768){errors++;break;}
   DWORD row[24]={dim,w,h,n,pair,order,group,phase,arm,delta.LowPart,(DWORD)delta.HighPart,call_errors,bad,hash,code14,code17,module53+0x1b14a,module53+0x1b17c,(DWORD)owned,pitch,size,started,stopped,0};
   for(DWORD k=0;k<24;k++)T53[at+k]=row[k];samples53++;S[94]=samples53;
   if(!started||!stopped||delta.HighPart<0||call_errors||bad)errors++;
  }
  if(!VirtualFree(owned,0,MEM_RELEASE))errors++;
 }
 T53[1]=samples53;T53[2]=errors;T53[3]=0x5354d00d;
 if(!file53("C:\\V53TIM.BIN",T53,sizeof(T53)))errors++;
}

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
   S[82]=module53+0x1b14a;S[83]=case53;S[84]=arm53;S[86]=S[87]=0;S[85]=1;DebugBreak();
   SetLastError(0x53535353);HRESULT hr=blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY);
   DWORD last=GetLastError(),finished=S[85],hash=0,bad=check_owned53(owned,size,case53*3+arm53,&hash);
   DWORD p=note53(3,case53,arm53,hr,last,hash,bad,S[87]);J[p+8]=S[86];J[p+9]=size;
   if(hr||bad||finished||S[86]!=1||S[87]!=3)errors++;save53();
  }
  if(case53==3)for(DWORD fault=0;fault<2;fault++)for(DWORD arm=0;arm<2;arm++){
   case53=100+fault;arm53=arm?2:0;
   if(!bytes53(arm53?new53:old53,5)||!extra53(arm53)){errors++;continue;}
   attest_extra53();reset_owned53(owned,size,pitch,w,h);DWORD page=(DWORD)owned+4096,previous;
   BOOL ok=VirtualProtect((void*)page,4096,fault?(PAGE_READWRITE|PAGE_GUARD):PAGE_NOACCESS,&previous);
   note53(7,case53,arm53,ok,previous,GetLastError(),page,0);if(!ok){errors++;continue;}
   S[82]=module53+0x1b14a;S[83]=case53;S[84]=arm53;S[88]=0;S[90]=page;S[91]=previous;S[85]=3;DebugBreak();
   RECT sr={1,1,w-2,h-2},dr={2,2,w-1,h-1};SetLastError(0x53535353);
   HRESULT hr=blit(&bitmap,owned,&dr,&bitmap,owned,&sr,0xffffffff,0xffffffff,SRCCOPY);
   DWORD last=GetLastError(),finished=S[85],ignored,hash=0;VirtualProtect((void*)page,4096,previous,&ignored);
   DWORD bad=check_owned53(owned,size,9+fault*2+arm,&hash);DWORD p=note53(6,case53,arm53,hr,last,S[88],bad,hash);J[p+8]=finished;
   if(hr||bad||S[88]!=1||finished)errors++;save53();
  }
  case53=case53>=100?3:case53;
  note53(23,case53,(DWORD)owned,size,0,0,0,0);if(!VirtualFree(owned,0,MEM_RELEASE))errors++;
 }
 timing53(blit);bytes53(old53,5);extra53(0);if(!file53("C:\\V53DPX.BIN",P,sizeof(P)))errors++;
 done:J[3]=0x53ddd00d;save53();S[96]=errors;S[97]=records;S[1]=5390;ExitProcess(errors);
}

static BOOL has53(const char*s,const char*q){for(DWORD n=0;s[n];n++){DWORD k=0;while(q[k]&&s[n+k]==q[k])k++;if(!q[k])return TRUE;}return FALSE;}
static BOOL remote53(HANDLE process,const void*data,DWORD n){DWORD previous,ignored,done=0;if(!VirtualProtectEx(process,(void*)base53,n,PAGE_EXECUTE_READWRITE,&previous))return FALSE;BOOL a=WriteProcessMemory(process,(void*)base53,data,n,&done);BOOL b=FlushInstructionCache(process,(void*)base53,n);BOOL c=VirtualProtectEx(process,(void*)base53,n,previous,&ignored);return a&&b&&c&&done==n;}
static void save_debug53(void){J[0]=0x53dbda7a;J[1]=records;J[2]=errors;file53("C:\\V53DBG.BIN",J,sizeof(J));}
static BOOL get53(HANDLE thread,CONTEXT*c){ZeroMemory(c,sizeof(*c));c->ContextFlags=CONTEXT_FULL;return GetThreadContext(thread,c);}
void WINAPI entry(void){if(has53(GetCommandLineA(),"--D53CHILD")){child53();return;}HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x53db0001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x53db0002);S[1]=5350;S[2]=0;SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);save_debug53();char exe[MAX_PATH],command[MAX_PATH+32];GetModuleFileNameA(0,exe,MAX_PATH);lstrcpyA(command,"\"");lstrcatA(command,exe);lstrcatA(command,"\" --D53CHILD");STARTUPINFOA startup;PROCESS_INFORMATION process;ZeroMemory(&startup,sizeof(startup));ZeroMemory(&process,sizeof(process));startup.cb=sizeof(startup);BOOL created=CreateProcessA(exe,command,0,0,FALSE,DEBUG_ONLY_THIS_PROCESS,0,0,&startup,&process);note53(30,created,process.dwProcessId,process.dwThreadId,GetLastError(),0,0,0);save_debug53();if(!created){errors++;goto finished;}DWORD started=GetTickCount(),initial_break=0,exited=0;
 while(!exited&&GetTickCount()-started<600000){DEBUG_EVENT event;ZeroMemory(&event,sizeof(event));if(!WaitForDebugEvent(&event,1000))continue;DWORD action=DBG_CONTINUE;
  if(event.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT){if(event.u.CreateProcessInfo.hFile)CloseHandle(event.u.CreateProcessInfo.hFile);if(event.u.CreateProcessInfo.hThread!=process.hThread)CloseHandle(event.u.CreateProcessInfo.hThread);if(event.u.CreateProcessInfo.hProcess!=process.hProcess)CloseHandle(event.u.CreateProcessInfo.hProcess);}
  else if(event.dwDebugEventCode==CREATE_THREAD_DEBUG_EVENT){if(event.u.CreateThread.hThread)CloseHandle(event.u.CreateThread.hThread);}
  else if(event.dwDebugEventCode==LOAD_DLL_DEBUG_EVENT){if(event.u.LoadDll.hFile)CloseHandle(event.u.LoadDll.hFile);}
  else if(event.dwDebugEventCode==EXCEPTION_DEBUG_EVENT){EXCEPTION_DEBUG_INFO*info=&event.u.Exception;EXCEPTION_RECORD*r=&info->ExceptionRecord;DWORD code=r->ExceptionCode;CONTEXT c;BOOL own_main=event.dwThreadId==process.dwThreadId;case53=S[83];arm53=S[84];base53=S[82];
   if(code==EXCEPTION_BREAKPOINT&&own_main&&(S[85]==1||S[85]==3)){
    BYTE actual[8];BYTE original[8]={0x6b,0xc0,3,0x0f,0xaf,0xcb,3,0xc8},alternative[8]={0x8d,4,0x40,0x0f,0xaf,0xcb,3,0xc8};DWORD n=0;BOOL read=ReadProcessMemory(process.hProcess,(void*)base53,actual,8,&n);DWORD p=note53(20,case53,arm53,S[85],read,n,base53,info->dwFirstChance);for(DWORD k=0;k<8;k++){((BYTE*)&J[p+24])[k]=actual[k];if(!read||n!=8||actual[k]!=(arm53==2?alternative[k]:original[k]))errors++;}
    if(S[85]==1){BYTE breakpoint=0xcc;if(!remote53(process.hProcess,&breakpoint,1))errors++;S[85]=2;steps53=0;}
   }
   else if(code==EXCEPTION_BREAKPOINT&&own_main&&(DWORD)r->ExceptionAddress==base53&&S[85]==2){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{context53(&c,initial53);DWORD p=note53(1,case53,arm53,c.Eip,code,(DWORD)r->ExceptionAddress,info->dwFirstChance,0);for(DWORD k=0;k<9;k++)J[p+8+k]=initial53[k];BYTE first=arm53==2?new53[0]:old53[0];if(!remote53(process.hProcess,&first,1))errors++;c.Eip=base53;c.EFlags|=0x100;if(!SetThreadContext(process.hThread,&c))errors++;S[86]++;}}
   else if(code==EXCEPTION_SINGLE_STEP&&own_main&&S[85]==2){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{DWORD values[9];context53(&c,values);DWORD expected=base53+(steps53==0?3:steps53==1?6:8);DWORD p=note53(2,case53,arm53,steps53,c.Eip,expected,code,info->dwFirstChance);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];if(c.Eip!=expected)errors++;steps53++;S[87]++;if(steps53==3){c.EFlags&=~0x100;S[85]=0;}else c.EFlags|=0x100;if(!SetThreadContext(process.hThread,&c))errors++;}}
   else if((code==EXCEPTION_ACCESS_VIOLATION||code==EXCEPTION_GUARD_PAGE)&&own_main&&S[85]==3){if(!get53(process.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{DWORD values[9];context53(&c,values);DWORD p=note53(5,case53,arm53,code,c.Eip,r->NumberParameters,r->NumberParameters?r->ExceptionInformation[0]:0,r->NumberParameters>1?r->ExceptionInformation[1]:0);for(DWORD k=0;k<9;k++)J[p+8+k]=values[k];J[p+17]=c.Eip;J[p+18]=code;J[p+19]=r->ExceptionFlags;J[p+20]=r->NumberParameters?r->ExceptionInformation[0]:0;J[p+21]=r->NumberParameters>1?r->ExceptionInformation[1]:0;DWORD ignored;if(!VirtualProtectEx(process.hProcess,(void*)S[90],4096,S[91],&ignored)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{S[88]++;S[85]=0;}}}
   else if(code==EXCEPTION_BREAKPOINT&&!initial_break){initial_break=1;note53(31,(DWORD)r->ExceptionAddress,event.dwThreadId,info->dwFirstChance,0,0,0,0);}
   else{note53(9,case53,arm53,code,(DWORD)r->ExceptionAddress,info->dwFirstChance,event.dwThreadId,0);action=DBG_EXCEPTION_NOT_HANDLED;}
  }
  else if(event.dwDebugEventCode==EXIT_PROCESS_DEBUG_EVENT){exited=1;J[7]=event.u.ExitProcess.dwExitCode;note53(32,J[7],S[96],S[97],0,0,0,0);if(J[7])errors+=J[7];}
  if(!ContinueDebugEvent(event.dwProcessId,event.dwThreadId,action)){errors++;break;}save_debug53();
 }
 if(!exited){errors++;TerminateProcess(process.hProcess,0x53dbdead);WaitForSingleObject(process.hProcess,5000);}CloseHandle(process.hThread);CloseHandle(process.hProcess);
 finished:J[3]=0x53dbd00d;J[4]=S[82]-0x1b14a;J[5]=S[82];J[6]=S[98];save_debug53();S[11]=errors;S[2]=errors?0x43b0bad0:0x43b0d00d;S[1]=5395;Sleep(5000);ExitProcess(errors);}
