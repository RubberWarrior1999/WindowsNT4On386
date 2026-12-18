#define COBJMACROS
#define DIRECTDRAW_VERSION 0x0300
#include <windows.h>
#include <ddraw.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
typedef HRESULT(WINAPI*CREATE53)(GUID*,LPDIRECTDRAW*,IUnknown*);
typedef struct {DWORD id,arm,errors,calls,checks,entered,left;LPDIRECTDRAWSURFACE surfaces[3];DWORD pointer[3],pitch[3],last_hash[3];} WORK53;
static WORK53 work53[2];static HANDLE start53;static volatile LONG ready53;
static volatile DWORD*S;static DWORD J[4096],errors53,records53;
static DWORD row53(DWORD kind,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){DWORD at=64+records53*16;if(at+16>4096){errors53++;return 0;}DWORD r[8]={kind,a,b,c,d,e,f,g};for(DWORD k=0;k<8;k++)J[at+k]=r[k];records53++;return at;}
static void save53(void){J[1]=records53;J[2]=errors53;DWORD n=0;HANDLE h=CreateFileA("C:\\V53CON.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);if(h==INVALID_HANDLE_VALUE){errors53++;return;}if(!WriteFile(h,J,sizeof(J),&n,0)||n!=sizeof(J)||!FlushFileBuffers(h))errors53++;CloseHandle(h);}
static BOOL patch53(BYTE*where,const BYTE*data,DWORD n){DWORD old,unused;if(!VirtualProtect(where,n,PAGE_EXECUTE_READWRITE,&old))return FALSE;for(DWORD i=0;i<n;i++)where[i]=data[i];BOOL ok=FlushInstructionCache(GetCurrentProcess(),where,n);return VirtualProtect(where,n,old,&unused)&&ok;}
static BYTE original53[5]={0x6b,0xc0,3,3,0xf2},replacement53[5]={0x8d,4,0x40,3,0xf2};
static DWORD WINAPI worker53(void*arg){WORK53*w=(WORK53*)arg;w->entered=GetCurrentThreadId();InterlockedIncrement(&ready53);if(WaitForSingleObject(start53,30000)!=WAIT_OBJECT_0){w->errors++;return 1;}
 for(DWORD c=0;c<3;c++){DWORD width=17+24*c,height=13+4*c;LPDIRECTDRAWSURFACE surface=w->surfaces[c];
  for(DWORD iteration=0;iteration<24;iteration++){
   DDSURFACEDESC d;ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);HRESULT hr=IDirectDrawSurface_Lock(surface,0,&d,DDLOCK_WAIT,0);
   if(hr||!d.lpSurface||d.lPitch<(LONG)(width*3)){w->errors++;break;}
   if(iteration==0){w->pointer[c]=(DWORD)d.lpSurface;w->pitch[c]=d.lPitch;}else if(w->pointer[c]!=(DWORD)d.lpSurface||w->pitch[c]!=(DWORD)d.lPitch)w->errors++;
   BYTE*bits=(BYTE*)d.lpSurface;
   for(DWORD y=0;y<height;y++)for(DWORD x=0;x<(DWORD)d.lPitch;x++)bits[y*d.lPitch+x]=x<width*3?(BYTE)(x*13+y*29+7+iteration+w->id*31):0xa5;
   if(IDirectDrawSurface_Unlock(surface,d.lpSurface)){w->errors++;break;}
   RECT source={1,1,width-2,height-2},dest={2,2,width-1,height-1};
   hr=IDirectDrawSurface_Blt(surface,&dest,surface,&source,DDBLT_WAIT,0);w->calls++;if(hr){w->errors++;break;}
   ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);hr=IDirectDrawSurface_Lock(surface,0,&d,DDLOCK_WAIT,0);if(hr){w->errors++;break;}bits=(BYTE*)d.lpSurface;
   DWORD hash=2166136261U;
   for(DWORD y=0;y<height;y++)for(DWORD x=0;x<(DWORD)d.lPitch;x++){
    DWORD px=x/3,b=x%3,xx=x,yy=y;if(x<width*3&&px>=2&&px<width-1&&y>=2&&y<height-1){xx=(px-1)*3+b;yy=y-1;}
    BYTE wanted=x<width*3?(BYTE)(xx*13+yy*29+7+iteration+w->id*31):0xa5,actual=bits[y*d.lPitch+x];
    if(actual!=wanted)w->errors++;hash=(hash^actual)*16777619U;w->checks++;
   }w->last_hash[c]=hash;if(IDirectDrawSurface_Unlock(surface,d.lpSurface))w->errors++;
  }
 }w->left=GetCurrentThreadId();return w->errors;
}
void WINAPI entry(void){HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x53c00001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x53c00002);S[1]=5351;S[2]=0;J[0]=0x53c0da7a;save53();SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);
 HMODULE module=LoadLibraryA("DDRAW.DLL");CREATE53 create=module?(CREATE53)GetProcAddress(module,"DirectDrawCreate"):0;DWORD base=(DWORD)module;
 if(!create){errors53++;goto done;}for(DWORD k=0;k<5;k++)if(((BYTE*)(base+0x1b17c))[k]!=original53[k])errors53++;
 for(DWORD k=0;k<3;k++)if(((BYTE*)(base+0x1b14a))[k]!=original53[k])errors53++;
 if(errors53)goto done;
 HWND window=CreateWindowExA(0,"STATIC","NT4 v53 concurrent DDRAW validation",WS_OVERLAPPEDWINDOW,0,0,320,240,0,0,GetModuleHandleA(0),0);
 if(!window){errors53++;goto done;}
 // Every arm gets the same two independent worker-owned surface sets. No code
 // writes occur from CreateThread until both threads have joined.
 for(DWORD arm=0;arm<3;arm++){
  S[83]=arm;LPDIRECTDRAW dd[2]={0,0};HANDLE threads[2]={0,0};DWORD refs[2][3];ZeroMemory(refs,sizeof(refs));
  ready53=0;ZeroMemory(work53,sizeof(work53));start53=CreateEventA(0,TRUE,FALSE,0);if(!start53){errors53++;break;}
  if(!patch53((BYTE*)(base+0x1b17c),arm?replacement53:original53,5)||!patch53((BYTE*)(base+0x1b14a),arm==2?replacement53:original53,3)){errors53++;CloseHandle(start53);break;}
  DWORD at=row53(1,arm,base+0x1b17c,base+0x1b14a,GetCurrentThreadId(),0,0,0);for(DWORD k=0;k<5;k++)((BYTE*)&J[at+8])[k]=((BYTE*)(base+0x1b17c))[k];for(DWORD k=0;k<3;k++)((BYTE*)&J[at+10])[k]=((BYTE*)(base+0x1b14a))[k];
  BOOL prepared=TRUE;
  for(DWORD i=0;i<2;i++){
   work53[i].id=i;work53[i].arm=arm;HRESULT hr=create((GUID*)(UINT_PTR)DDCREATE_EMULATIONONLY,&dd[i],0);row53(2,arm,i,hr,(DWORD)dd[i],0,0,0);
   if(hr||!dd[i]){errors53++;prepared=FALSE;break;}hr=IDirectDraw_SetCooperativeLevel(dd[i],window,DDSCL_NORMAL);if(hr){errors53++;prepared=FALSE;break;}
   for(DWORD c=0;c<3;c++){
    DDSURFACEDESC d;ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);d.dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT|DDSD_PIXELFORMAT;d.dwWidth=17+24*c;d.dwHeight=13+4*c;d.ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_SYSTEMMEMORY;d.ddpfPixelFormat.dwSize=sizeof(d.ddpfPixelFormat);d.ddpfPixelFormat.dwFlags=DDPF_RGB;d.ddpfPixelFormat.dwRGBBitCount=24;d.ddpfPixelFormat.dwRBitMask=0xff0000;d.ddpfPixelFormat.dwGBitMask=0xff00;d.ddpfPixelFormat.dwBBitMask=0xff;
    hr=IDirectDraw_CreateSurface(dd[i],&d,&work53[i].surfaces[c],0);if(hr||!work53[i].surfaces[c]){errors53++;prepared=FALSE;break;}
    refs[i][c]=IDirectDrawSurface_AddRef(work53[i].surfaces[c]);row53(3,arm,i,c,hr,(DWORD)work53[i].surfaces[c],refs[i][c],(*(DWORD**)work53[i].surfaces[c])[5]);
   }
  }
  if(prepared){for(DWORD i=0;i<2;i++){threads[i]=CreateThread(0,0,worker53,&work53[i],0,0);if(!threads[i])errors53++;}
   DWORD begin=GetTickCount();while(ready53<2&&GetTickCount()-begin<10000)Sleep(1);if(ready53!=2)errors53++;
   SetEvent(start53);
   // Join unconditionally; no thread is killed and no object/code is changed live.
   for(DWORD i=0;i<2;i++)if(threads[i]){DWORD waited=WaitForSingleObject(threads[i],INFINITE),code=~0U;GetExitCodeThread(threads[i],&code);row53(4,arm,i,waited,code,work53[i].calls,work53[i].checks,work53[i].errors);if(waited||code||work53[i].calls!=72)errors53++;CloseHandle(threads[i]);}
  }
  for(DWORD i=0;i<2;i++){
   for(DWORD c=0;c<3;c++)if(work53[i].surfaces[c]){DWORD hash=work53[i].last_hash[c];row53(5,arm,i,c,work53[i].pointer[c],work53[i].pitch[c],hash,work53[i].entered);DWORD one=refs[i][c]?IDirectDrawSurface_Release(work53[i].surfaces[c]):~0U;DWORD zero=IDirectDrawSurface_Release(work53[i].surfaces[c]);row53(6,arm,i,c,one,zero,work53[i].left,0);if(one!=1||zero!=0)errors53++;}
   if(dd[i])IDirectDraw_Release(dd[i]);
  }CloseHandle(start53);save53();
 }
 if(!patch53((BYTE*)(base+0x1b17c),original53,5)||!patch53((BYTE*)(base+0x1b14a),original53,3))errors53++;DestroyWindow(window);
 done:J[3]=0x53c0d00d;save53();S[10]=records53;S[11]=errors53;S[2]=errors53?0x43b0bad0:0x43b0d00d;S[1]=5396;Sleep(5000);ExitProcess(errors53);
}
