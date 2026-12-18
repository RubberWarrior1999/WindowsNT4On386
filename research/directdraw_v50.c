#define COBJMACROS
#define DIRECTDRAW_VERSION 0x0300
#include <windows.h>
#include <ddraw.h>
void* memset(void*p,int c,size_t n){volatile BYTE*q=p;while(n--)*q++=(BYTE)c;return p;}
static DWORD J[16384],used,failures;static volatile DWORD*S;
static void row(DWORD k,DWORD a,DWORD b,DWORD c,DWORD d,DWORD e,DWORD f,DWORD g){DWORD p=64+used*8;if(p+8>=16384){failures++;return;}J[p]=k;J[p+1]=a;J[p+2]=b;J[p+3]=c;J[p+4]=d;J[p+5]=e;J[p+6]=f;J[p+7]=g;used++;S[10]=used;}
static LRESULT CALLBACK proc(HWND w,UINT m,WPARAM a,LPARAM b){return DefWindowProcA(w,m,a,b);}
static void blits(LPDIRECTDRAW dd,DWORD selection){DWORD format,n;HRESULT hr;for(format=0;format<4;format++)for(n=0;n<3;n++){
 DWORD bits=32-format*8;if(format==2)bits=16;if(format==3)bits=8;DWORD width=16+n*13,height=8+n*3,x,y,bytes=bits/8;DDSURFACEDESC d,l;LPDIRECTDRAWSURFACE src=0,dst=0;
 ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);d.dwFlags=DDSD_CAPS|DDSD_WIDTH|DDSD_HEIGHT|DDSD_PIXELFORMAT;d.dwWidth=width;d.dwHeight=height;d.ddsCaps.dwCaps=DDSCAPS_OFFSCREENPLAIN|DDSCAPS_SYSTEMMEMORY;
 d.ddpfPixelFormat.dwSize=sizeof(d.ddpfPixelFormat);d.ddpfPixelFormat.dwFlags=DDPF_RGB|(bits==8?DDPF_PALETTEINDEXED8:0);d.ddpfPixelFormat.dwRGBBitCount=bits;d.ddpfPixelFormat.dwRBitMask=bits==16?0xf800:bits>=24?0xff0000:0;d.ddpfPixelFormat.dwGBitMask=bits==16?0x7e0:bits>=24?0xff00:0;d.ddpfPixelFormat.dwBBitMask=bits==16?0x1f:bits>=24?0xff:0;
 hr=IDirectDraw_CreateSurface(dd,&d,&src,0);row(20,selection,bits,width,height,hr,0,0);if(FAILED(hr))continue;
 hr=IDirectDraw_CreateSurface(dd,&d,&dst,0);row(21,selection,bits,width,height,hr,0,0);if(FAILED(hr)){IDirectDrawSurface_Release(src);continue;}
 ZeroMemory(&l,sizeof(l));l.dwSize=sizeof(l);hr=IDirectDrawSurface_Lock(src,0,&l,DDLOCK_WAIT,0);row(22,selection,bits,width,height,hr,l.lPitch,0);if(FAILED(hr)){IDirectDrawSurface_Release(dst);IDirectDrawSurface_Release(src);continue;}
 for(y=0;y<height;y++)for(x=0;x<width*bytes;x++)((BYTE*)l.lpSurface)[y*l.lPitch+x]=(BYTE)(x+y+n);IDirectDrawSurface_Unlock(src,l.lpSurface);
 RECT sr={1,1,width-1,height-1},dr={0,0,width-2,height-2};hr=IDirectDrawSurface_Blt(dst,&dr,src,&sr,DDBLT_WAIT,0);row(23,selection,bits,width,height,hr,0,0);
 if(SUCCEEDED(hr)){DWORD bad=0;ZeroMemory(&l,sizeof(l));l.dwSize=sizeof(l);hr=IDirectDrawSurface_Lock(dst,0,&l,DDLOCK_WAIT,0);if(SUCCEEDED(hr)){for(y=0;y<height-2;y++)for(x=0;x<(width-2)*bytes;x++)if(((BYTE*)l.lpSurface)[y*l.lPitch+x]!=(BYTE)(x+bytes+y+1+n))bad++;IDirectDrawSurface_Unlock(dst,l.lpSurface);}row(24,selection,bits,width,height,hr,bad,0);if(FAILED(hr)||bad)failures++;}
 IDirectDrawSurface_Release(dst);IDirectDrawSurface_Release(src);
}}
void WINAPI entry(void){HANDLE map=OpenFileMappingA(FILE_MAP_ALL_ACCESS,FALSE,"NT4V43Data");if(!map)ExitProcess(0x50010001);S=(volatile DWORD*)MapViewOfFileEx(map,FILE_MAP_ALL_ACCESS,0,0,16384,(void*)0x69000000);if(!S)ExitProcess(0x50010002);
 SetErrorMode(SEM_FAILCRITICALERRORS|SEM_NOGPFAULTERRORBOX);J[0]=0x5001da7a;S[1]=1500;WNDCLASSA wc;ZeroMemory(&wc,sizeof(wc));wc.lpfnWndProc=proc;wc.hInstance=GetModuleHandleA(0);wc.lpszClassName="NT4v50DD";RegisterClassA(&wc);HWND w=CreateWindowExA(0,wc.lpszClassName,"NT4 v50 DirectDraw",WS_OVERLAPPEDWINDOW|WS_VISIBLE,0,0,320,240,0,0,wc.hInstance,0);
 HDC dc=GetDC(0);row(1,GetDeviceCaps(dc,BITSPIXEL),GetDeviceCaps(dc,PLANES),GetDeviceCaps(dc,HORZRES),GetDeviceCaps(dc,VERTRES),GetDeviceCaps(dc,TECHNOLOGY),GetDeviceCaps(dc,RASTERCAPS),0);ReleaseDC(0,dc);
 DEVMODEA mode;DWORD i;for(i=0;i<128;i++){ZeroMemory(&mode,sizeof(mode));mode.dmSize=sizeof(mode);if(!EnumDisplaySettingsA(0,i,&mode))break;row(2,i,mode.dmBitsPerPel,mode.dmPelsWidth,mode.dmPelsHeight,mode.dmDisplayFrequency,0,0);}J[8]=i;
 HMODULE dll=LoadLibraryA("DDRAW.DLL");typedef HRESULT(WINAPI*CREATE)(GUID*,LPDIRECTDRAW*,IUnknown*);CREATE create=dll?(CREATE)GetProcAddress(dll,"DirectDrawCreate"):0;row(3,dll!=0,create!=0,GetLastError(),0,0,0,0);
 for(i=0;i<3;i++){LPDIRECTDRAW dd=0;HRESULT hr=create?create((GUID*)(UINT_PTR)i,&dd,0):E_FAIL;row(4,i,hr,dd!=0,0,0,0,0);if(SUCCEEDED(hr)&&dd){hr=IDirectDraw_SetCooperativeLevel(dd,w,DDSCL_NORMAL);row(5,i,hr,0,0,0,0,0);if(SUCCEEDED(hr))blits(dd,i);IDirectDraw_Release(dd);}}
 if(dll)FreeLibrary(dll);DestroyWindow(w);J[1]=used;J[2]=failures;J[3]=0x5001d00d;DWORD written=0;HANDLE f=CreateFileA("C:\\V50DD.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);BOOL ok=f!=INVALID_HANDLE_VALUE&&WriteFile(f,J,sizeof(J),&written,0)&&written==sizeof(J)&&FlushFileBuffers(f);if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);S[11]=ok?failures:0x50010003;S[2]=ok&&!failures?0x43b0d00d:0x43b0bad0;S[1]=1590;Sleep(5000);ExitProcess(S[11]);}
