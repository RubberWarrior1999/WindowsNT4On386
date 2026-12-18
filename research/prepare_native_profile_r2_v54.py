"""Add native conversion and an actual screen-pixel presentation check before the first run."""
from v54_common import *
from build_guest_v54 import build

CONVERSION=r'''
 {DWORD w=17,h=13;DDSURFACEDESC d;LPDIRECTDRAWSURFACE source32=0,target24=0;
 description54(&d,w,h,32);HRESULT a=IDirectDraw_CreateSurface(dd,&d,&source32,0);
 description54(&d,w,h,24);HRESULT b=IDirectDraw_CreateSurface(dd,&d,&target24,0);
 HRESULT locked=~0U,converted=~0U;DWORD pitch=0,bad=~0U,hash=0;
 if(!a&&!b){ZeroMemory(&d,sizeof(d));d.dwSize=sizeof(d);locked=IDirectDrawSurface_Lock(source32,0,&d,DDLOCK_WAIT,0);
  if(!locked&&d.lPitch>=(LONG)(w*4)&&d.lPitch<=1024){for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w;x++){BYTE*p=(BYTE*)d.lpSurface+y*d.lPitch+x*4;p[0]=(BYTE)(x*39+y*29+7);p[1]=(BYTE)(x*39+y*29+20);p[2]=(BYTE)(x*39+y*29+33);p[3]=0;}HRESULT u=IDirectDrawSurface_Unlock(source32,d.lpSurface);if(u)errors++;
   if(snapshot54(target24,w,h,0,9,&pitch)){for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w*3;x++)expected[y*pitch+x]=(BYTE)(x*13+y*29+7);RECT r={0,0,w,h};S[80]=9;converted=IDirectDrawSurface_Blt(target24,&r,source32,&r,DDBLT_WAIT,0);S[80]=0;if(!converted){bad=verify54(target24,w,h,32,&hash);if(bad)errors++;}}
  }else if(!locked){IDirectDrawSurface_Unlock(source32,d.lpSurface);errors++;}}
 note54(7,a,b,locked,converted,pitch,bad,hash);if(source32)IDirectDrawSurface_Release(source32);if(target24)IDirectDrawSurface_Release(target24);}
'''

def main():
    source=ROOT/'DDRAW_native_profile_v54.c';text=source.read_text(encoding='utf-8')
    marker=' // Presentation has its own phase'
    assert text.count(marker)==1;text=text.replace(marker,CONVERSION+'\n'+marker)
    old='DWORD matches=0;if(!dc_hr'
    new='DWORD matches=0,nearest_matches=0,screen_matches=0,display_bits=0,display_planes=0;if(!dc_hr'
    assert text.count(old)==1;text=text.replace(old,new)
    old='if(GetPixel(target,x,y)==want)matches++;'
    new='COLORREF actual=GetPixel(target,x,y);if(actual==want)matches++;if(actual==GetNearestColor(target,want))nearest_matches++;'
    assert text.count(old)==1;text=text.replace(old,new)
    old='IDirectDrawSurface_ReleaseDC(surface,source);'
    new='''IDirectDrawSurface_ReleaseDC(surface,source);
 display_bits=GetDeviceCaps(target,BITSPIXEL);display_planes=GetDeviceCaps(target,PLANES);
 POINT point={0,0};BOOL located=ClientToScreen(window,&point);HDC screen=GetDC(0);
 if(located&&screen){for(DWORD y=0;y<h;y++)for(DWORD x=0;x<w;x++){DWORD c=color54(x,y,pitch);COLORREF want=RGB((c>>16)&255,(c>>8)&255,c&255),actual=GetPixel(screen,point.x+x,point.y+y);((DWORD*)frames[33])[y*w+x]=actual;if(actual==GetNearestColor(screen,want))screen_matches++;}ReleaseDC(0,screen);}
'''
    assert text.count(old)==1;text=text.replace(old,new)
    old='note54(6,hr,dc_hr,copied,matches,w*h,IsWindowVisible(window),GetForegroundWindow()==window);'
    new='DWORD at=note54(6,hr,dc_hr,copied,matches,w*h,IsWindowVisible(window),GetForegroundWindow()==window);J[at+8]=display_bits;J[at+9]=display_planes;J[at+10]=nearest_matches;J[at+11]=screen_matches;J[at+12]=w;J[at+13]=h;'
    assert text.count(old)==1;text=text.replace(old,new)
    output=ROOT/'DDRAW_native_profile_r2_v54.c';put(output,text.encode())
    emit('native-profile-r2-build.json',build(output,OUT/'native-profile-lab-r2'))
    protocol=read(OUT/'native-profile-predeclared.json')
    protocol.update(source_sha256=sha(output),prepared_r1_not_executed=True,
        phases=['startup','down-right overlap','up-left overlap','horizontal overlap','vertical overlap','source key','destination key','both keys','color fill','32-to-24-bit conversion','GDI screen presentation','documented unlock error'],
        screen_verification='GetPixel of owned guest-window client rectangle through screen DC; compare GetNearestColor for actual display depth',
        no_native_buffer_protection_changes=True,conversion_failures_preserved=True,
        screen_COLORREF_capture_bytes=17*13*4)
    emit('native-profile-r2-predeclared.json',protocol)
    print('First-run probe includes conversion and guest screen presentation, with aggregate counters only',flush=True)

if __name__=='__main__':main()
