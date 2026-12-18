#define COBJMACROS
#define DIRECTDRAW_VERSION 0x0300
#include <windows.h>
#include <ddraw.h>
#include "DDRAW_binding_sites_v54.h"
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef HRESULT(WINAPI*FACTORY54)(GUID*,LPDIRECTDRAW*,IUnknown*);
static volatile DWORD*S;
static DWORD J[8192],Q[4096],records,errors;
static BYTE initial[16384],expected[16384],frames[40][16384];
static DWORD module_base,module_size;
static BOOL file54(const char*n,const void*p,DWORD size){DWORD done=0;HANDLE h=CreateFileA(n,GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE)return FALSE;BOOL ok=WriteFile(h,p,size,&done,0)&&done==size;ok=FlushFileBuffers(h)&&ok;CloseHandle(h);return ok;}
static DWORD note54(DWORD kind,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){DWORD at=64+records*32;if(at+32>8192){errors++;return 0;}J[at]=kind;J[at+1]=a;J[at+2]=b;J[at+3]=c;J[at+4]=d;J[at+5]=e;J[at+6]=f;J[at+7]=g;records++;return at;}
static void save54(void){J[1]=records;J[2]=errors;if(!file54("C:\\V54NAT.BIN",J,sizeof(J)))errors++;}
static void mapping54(void){HANDLE h=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!h)ExitProcess(0x54000001);S=(volatile DWORD*)MapViewOfFileEx(h,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x54000002);}
static void description54(DDSURFACEDESC*d,DWORD w,DWORD h,DWORD bits){ZeroMemory(d,sizeof(*d));d->dwSize=sizeof(*d);d->dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT|DDSD_PIXELFORMAT;d->dwWidth=w;d->dwHeight=h;d->ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_SYSTEMMEMORY;d->ddpfPixelFormat.dwSize=sizeof(d->ddpfPixelFormat);d->ddpfPixelFormat.dwFlags=DDPF_RGB;d->ddpfPixelFormat.dwRGBBitCount=bits;d->ddpfPixelFormat.dwRBitMask=0xff0000;d->ddpfPixelFormat.dwGBitMask=0xff00;d->ddpfPixelFormat.dwBBitMask=0xff;}
static BOOL snapshot54(LPDIRECTDRAWSURFACE surface,DWORD w,DWORD h,DWORD id,DWORD op,DWORD*stride){DDSURFACEDESC d;ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);HRESULT hr=IDirectDrawSurface_Lock(surface,0,&d,DDLOCK_WAIT,0);if(hr){note54(90,id,op,hr,0,0,0,0);errors++;return FALSE;}DWORD pitch=d.lPitch,size=pitch*h;BOOL valid=pitch>=w*3&&pitch<=1024&&size<=sizeof(initial)&&d.ddpfPixelFormat.dwRGBBitCount==24;if(!valid){IDirectDrawSurface_Unlock(surface,d.lpSurface);errors++;return FALSE;}
 MEMORY_BASIC_INFORMATION m;ZeroMemory(&m,sizeof(m));DWORD queried=VirtualQuery(d.lpSurface,&m,sizeof(m));DWORD at=note54(2,id,op,(DWORD)d.lpSurface,pitch,size,queried,d.ddpfPixelFormat.dwRGBBitCount);J[at+8]=(DWORD)m.BaseAddress;J[at+9]=(DWORD)m.AllocationBase;J[at+10]=m.RegionSize;J[at+11]=m.State;J[at+12]=m.Protect;J[at+13]=m.Type;J[at+14]=module_base;J[at+15]=module_size;
 if((DWORD)d.lpSurface<module_base+module_size&&(DWORD)d.lpSurface+size>module_base)errors++;
 for(DWORD y=0;y<h;y++)for(DWORD x=0;x<pitch;x++){BYTE b=x<w*3?(BYTE)(x*13+y*29+7+op*17+id*3):0xa5;((BYTE*)d.lpSurface)[y*pitch+x]=b;initial[y*pitch+x]=expected[y*pitch+x]=b;}
 *stride=pitch;S[90]=(DWORD)d.lpSurface;S[91]=pitch;S[93]=0;S[95]=(DWORD)surface;hr=IDirectDrawSurface_Unlock(surface,d.lpSurface);if(!hr)S[93]=1;if(hr)errors++;return hr==0;}
static DWORD color54(DWORD x,DWORD y,DWORD pitch){DWORD at=y*pitch+x*3;return initial[at]|((DWORD)initial[at+1]<<8)|((DWORD)initial[at+2]<<16);}
static DWORD verify54(LPDIRECTDRAWSURFACE surface,DWORD w,DWORD h,DWORD slot,DWORD*hash){DDSURFACEDESC d;ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);HRESULT hr=IDirectDrawSurface_Lock(surface,0,&d,DDLOCK_WAIT,0);if(hr){errors++;return ~0U;}DWORD size=d.lPitch*h,bad=0;if(size>16384){errors++;IDirectDrawSurface_Unlock(surface,d.lpSurface);return ~0U;}*hash=2166136261U;for(DWORD k=0;k<size;k++){BYTE b=((BYTE*)d.lpSurface)[k];frames[slot][k]=b;*hash=(*hash^b)*16777619U;if(b!=expected[k])bad++;}hr=IDirectDrawSurface_Unlock(surface,d.lpSurface);if(hr)errors++;return bad;}
static void native_child54(void){mapping54();S[1]=5450;J[0]=0x54a0da7a;SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);save54();HMODULE dll=LoadLibraryA("DDRAW.DLL");FACTORY54 create=dll?(FACTORY54)GetProcAddress(dll,"DirectDrawCreate"):0;if(!create){errors++;goto done;}module_base=(DWORD)dll;module_size=((IMAGE_NT_HEADERS*)((BYTE*)dll+((IMAGE_DOS_HEADER*)dll)->e_lfanew))->OptionalHeader.SizeOfImage;J[4]=module_base;J[5]=module_size;S[82]=module_base;S[98]=module_size;S[85]=1;DebugBreak();if(S[85]!=2){errors++;goto done;}
 HWND window=CreateWindowExA(0,"STATIC","NT4 native surface contract v54",WS_OVERLAPPEDWINDOW,0,0,240,180,0,0,GetModuleHandleA(0),0);LPDIRECTDRAW dd=0;HRESULT hr=create((GUID*)(UINT_PTR)DDCREATE_EMULATIONONLY,&dd,0);note54(1,hr,(DWORD)dd,(DWORD)window,0,0,0,0);if(hr||!dd||!window){errors++;goto done;}hr=IDirectDraw_SetCooperativeLevel(dd,window,DDSCL_NORMAL);if(hr){errors++;goto done;}
 for(DWORD id=0;id<2;id++){DWORD w=id==3?97:17+id*24,h=id==3?49:13+id*4;DDSURFACEDESC d;description54(&d,w,h,24);LPDIRECTDRAWSURFACE surface=0;hr=IDirectDraw_CreateSurface(dd,&d,&surface,0);if(hr){note54(91,id,hr,w,h,0,0,0);errors++;continue;}DWORD ref=IDirectDrawSurface_AddRef(surface);S[94]=ref;DDSCAPS caps;ZeroMemory(&caps,sizeof(caps));HRESULT cap_hr=IDirectDrawSurface_GetCaps(surface,&caps);ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);HRESULT desc_hr=IDirectDrawSurface_GetSurfaceDesc(surface,&d);HRESULT lost=IDirectDrawSurface_IsLost(surface);note54(3,id,ref,cap_hr,caps.dwCaps,desc_hr,lost,d.ddpfPixelFormat.dwRGBBitCount);if(ref!=2||cap_hr||desc_hr||lost)errors++;
  for(DWORD op=0;op<4;op+=3){DWORD pitch=0;if(!snapshot54(surface,w,h,id,op,&pitch))continue;RECT sr={1,1,w-2,h-2},dr={2,2,w-1,h-1};BOOL up=op==1||op==2||((op>=4&&op<=6)&&(id&1));if(up){sr.left=sr.top=2;sr.right=w-1;sr.bottom=h-1;dr.left=dr.top=1;dr.right=w-2;dr.bottom=h-2;}if(op==2){sr.top=dr.top=1;sr.bottom=dr.bottom=h-2;}if(op==3){sr.left=dr.left=1;sr.right=dr.right=w-2;}
   DWORD flags=DDBLT_WAIT,src_key=color54(2,2,pitch),dst_key=src_key;BOOL ks=op==4||op==6,kd=op==5||op==6;HRESULT key_hr=0;DDCOLORKEY key;key.dwColorSpaceLowValue=key.dwColorSpaceHighValue=src_key;if(ks){key_hr=IDirectDrawSurface_SetColorKey(surface,DDCKEY_SRCBLT,&key);flags|=DDBLT_KEYSRC;}if(kd){HRESULT k=IDirectDrawSurface_SetColorKey(surface,DDCKEY_DESTBLT,&key);if(k)key_hr=k;flags|=DDBLT_KEYDEST;}
   DDBLTFX fx;ZeroMemory(&fx,sizeof(fx));fx.dwSize=sizeof(fx);fx.dwFillColor=0x314159;if(op==7){flags|=DDBLT_COLORFILL;dr.left=dr.top=1;dr.right=w-1;dr.bottom=h-1;}
   for(LONG y=dr.top;y<dr.bottom;y++)for(LONG x=dr.left;x<dr.right;x++){DWORD at=y*pitch+x*3;if(op==7){expected[at]=0x59;expected[at+1]=0x41;expected[at+2]=0x31;}else{DWORD sx=sr.left+x-dr.left,sy=sr.top+y-dr.top;DWORD sc=color54(sx,sy,pitch),dc=color54(x,y,pitch);if((!ks||sc!=src_key)&&(!kd||dc==dst_key))for(DWORD b=0;b<3;b++)expected[at+b]=initial[sy*pitch+sx*3+b];}}
   S[80]=op+1;S[81]=id;hr=key_hr?key_hr:IDirectDrawSurface_Blt(surface,&dr,op==7?0:surface,op==7?0:&sr,flags,op==7?&fx:0);S[80]=0;DWORD hash=0,bad=0xffffffff;if(!hr){bad=verify54(surface,w,h,id*8+op,&hash);if(bad)errors++;}DWORD at=note54(4,id,op,hr,flags,bad,hash,pitch);J[at+8]=w;J[at+9]=h;J[at+10]=src_key;J[at+11]=dst_key;J[at+12]=key_hr;J[at+13]=up;
  }
  // Legal interface error: an unlock with no outstanding lock. No buffer is touched.
  S[80]=11;HRESULT extra_unlock=IDirectDrawSurface_Unlock(surface,0);S[80]=0;HRESULT after_lost=IDirectDrawSurface_IsLost(surface);DWORD one=IDirectDrawSurface_Release(surface),zero=IDirectDrawSurface_Release(surface);note54(5,id,extra_unlock,after_lost,one,zero,0,0);if(after_lost||one!=1||zero)errors++;save54();
 }

 S[85]=3;DebugBreak();if(S[85])errors++;IDirectDraw_Release(dd);DestroyWindow(window);
 if(!file54("C:\\V54PIX.BIN",frames,sizeof(frames)))errors++;
 done:J[3]=0x54a0d00d;save54();S[96]=errors;S[97]=records;ExitProcess(errors);}
static BOOL has54(const char*s,const char*q){for(DWORD n=0;s[n];n++){DWORD k=0;while(q[k]&&s[n+k]==q[k])k++;if(!q[k])return TRUE;}return FALSE;}
static BOOL remote54(HANDLE p,DWORD address,BYTE value){DWORD old,ignored,done=0;if(!VirtualProtectEx(p,(void*)address,1,PAGE_EXECUTE_READWRITE,&old))return FALSE;BOOL ok=WriteProcessMemory(p,(void*)address,&value,1,&done)&&done==1;ok=FlushInstructionCache(p,(void*)address,1)&&ok;return VirtualProtectEx(p,(void*)address,1,old,&ignored)&&ok;}
static DWORD reg54(CONTEXT*c,DWORD reg){switch(reg){case 0:return c->Eax;case 1:return c->Ecx;case 2:return c->Edx;case 3:return c->Ebx;case 4:return c->Esp;case 5:return c->Ebp;case 6:return c->Esi;default:return c->Edi;}}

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

void WINAPI entry(void){if(has54(GetCommandLineA(),"--N54CHILD")){native_child54();return;}mapping54();S[1]=5450;S[2]=0;Q[0]=0x54a9da7a;for(DWORD p=0;p<12;p++)for(DWORD i=0;i<NSITES54;i++){DWORD at=64+(p*NSITES54+i)*8;Q[at+2]=~0U;Q[at+5]=sites54[i][1];Q[at+6]=sites54[i][0];Q[at+7]=sites54[i][2];}
 char exe[MAX_PATH],command[MAX_PATH+32];GetModuleFileNameA(0,exe,MAX_PATH);lstrcpyA(command,"\"");lstrcatA(command,exe);lstrcatA(command,"\" --N54CHILD");STARTUPINFOA si;PROCESS_INFORMATION pi;ZeroMemory(&si,sizeof(si));ZeroMemory(&pi,sizeof(pi));si.cb=sizeof(si);BOOL made=CreateProcessA(exe,command,0,0,FALSE,DEBUG_ONLY_THIS_PROCESS,0,0,&si,&pi);if(!made){errors++;goto finish;}DWORD start=GetTickCount(),initial_break=0,exited=0,installed=0,base=0,before=0,phase=0;int active=-1;
 while(!exited&&GetTickCount()-start<300000){DEBUG_EVENT e;ZeroMemory(&e,sizeof(e));if(!WaitForDebugEvent(&e,1000))continue;DWORD action=DBG_CONTINUE;
  if(e.dwDebugEventCode==CREATE_PROCESS_DEBUG_EVENT){if(e.u.CreateProcessInfo.hFile)CloseHandle(e.u.CreateProcessInfo.hFile);if(e.u.CreateProcessInfo.hThread!=pi.hThread)CloseHandle(e.u.CreateProcessInfo.hThread);if(e.u.CreateProcessInfo.hProcess!=pi.hProcess)CloseHandle(e.u.CreateProcessInfo.hProcess);}
  else if(e.dwDebugEventCode==CREATE_THREAD_DEBUG_EVENT){if(e.u.CreateThread.hThread)CloseHandle(e.u.CreateThread.hThread);}
  else if(e.dwDebugEventCode==LOAD_DLL_DEBUG_EVENT){if(e.u.LoadDll.hFile)CloseHandle(e.u.LoadDll.hFile);}
  else if(e.dwDebugEventCode==EXCEPTION_DEBUG_EVENT){DWORD code=e.u.Exception.ExceptionRecord.ExceptionCode,address=(DWORD)e.u.Exception.ExceptionRecord.ExceptionAddress;BOOL own=e.dwThreadId==pi.dwThreadId;CONTEXT c;ZeroMemory(&c,sizeof(c));c.ContextFlags=CONTEXT_FULL;
   if(code==EXCEPTION_BREAKPOINT&&own&&S[85]==1&&!installed){base=S[82];Q[4]=base;Q[5]=S[98];Q[8]=NSITES54;for(DWORD i=0;i<NSITES54;i++){BYTE actual[3];DWORD n=0;BOOL ok=ReadProcessMemory(pi.hProcess,(void*)(base+sites54[i][0]),actual,3,&n);DWORD word=actual[0]|((DWORD)actual[1]<<8)|((DWORD)actual[2]<<16);if(!ok||n!=3||word!=sites54[i][2])errors++;}if(!errors){for(DWORD i=0;i<NSITES54;i++)if(!remote54(pi.hProcess,base+sites54[i][0],0xcc))errors++;installed=1;S[85]=2;}}
   else if(code==EXCEPTION_BREAKPOINT&&own&&S[85]==3){for(DWORD i=0;i<NSITES54;i++)if(!remote54(pi.hProcess,base+sites54[i][0],(BYTE)sites54[i][2]))errors++;installed=0;S[85]=0;Q[13]=1;}
   else if(code==EXCEPTION_SINGLE_STEP&&own&&active>=0){if(!GetThreadContext(pi.hThread,&c)){errors++;action=DBG_EXCEPTION_NOT_HANDLED;}else{DWORD at=64+(phase*NSITES54+active)*8;Q[at+1]++;Q[7]++;if(c.Eip!=base+sites54[active][0]+3||reg54(&c,sites54[active][1])!=before*3){Q[at+4]++;errors++;}if(!remote54(pi.hProcess,base+sites54[active][0],0xcc))errors++;c.EFlags&=~0x100;if(!SetThreadContext(pi.hThread,&c))errors++;active=-1;}}
   else if(code==EXCEPTION_BREAKPOINT&&own&&installed){int found=-1;for(DWORD i=0;i<NSITES54;i++)if(address==base+sites54[i][0])found=i;if(found<0||active>=0||!GetThreadContext(pi.hThread,&c)){errors++;Q[9]++;action=DBG_EXCEPTION_NOT_HANDLED;}else{active=found;phase=S[80]<12?S[80]:0;before=reg54(&c,sites54[active][1]);binding54(pi.hProcess,&c,sites54[active][0],phase);DWORD at=64+(phase*NSITES54+active)*8;Q[at]++;if(before<Q[at+2])Q[at+2]=before;if(before>Q[at+3])Q[at+3]=before;Q[6]++;if(!remote54(pi.hProcess,address,(BYTE)sites54[active][2]))errors++;c.Eip=address;c.EFlags|=0x100;if(!SetThreadContext(pi.hThread,&c))errors++;}}
   else if(code==EXCEPTION_BREAKPOINT&&!initial_break){initial_break=1;}
   else{Q[9]++;action=DBG_EXCEPTION_NOT_HANDLED;}
  }else if(e.dwDebugEventCode==EXIT_PROCESS_DEBUG_EVENT){exited=1;Q[10]=e.u.ExitProcess.dwExitCode;if(Q[10])errors+=Q[10];}
  if(!ContinueDebugEvent(e.dwProcessId,e.dwThreadId,action)){errors++;break;}
 }
 if(!exited){errors++;TerminateProcess(pi.hProcess,0x54abdead);WaitForSingleObject(pi.hProcess,5000);}CloseHandle(pi.hThread);CloseHandle(pi.hProcess);
 finish:Q[1]=Q[7];Q[2]=errors;Q[3]=0x54a9d00d;Q[12]=S[96];if(!file54("C:\\V54CNT.BIN",Q,sizeof(Q)))errors++;S[10]=Q[6];S[11]=errors;S[2]=errors?0x43b0bad0:0x43b0d00d;S[1]=5495;Sleep(5000);ExitProcess(errors);}
