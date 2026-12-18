"""Predeclare and build new-window debugging plus controlled full-function timing."""
from v53_common import *
from build_guest_v53 import build

TIMING=r'''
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
'''

def main():
    parent=ROOT/'DDRAW_function_debug_v53.c'
    text=parent.read_text(encoding='utf-8')
    needle='static void WINAPI child53(void)'
    assert text.count(needle)==1
    text=text.replace(needle,TIMING+'\n'+needle)
    # The child still patches 1B17C using base53. Only the debugger watches 1B14A.
    assert text.count('S[82]=base53;')==2
    text=text.replace('S[82]=base53;','S[82]=module53+0x1b14a;')
    needle=' bytes53(old53,5);extra53(0);if(!file53'
    assert text.count(needle)==1
    text=text.replace(needle,' timing53(blit);bytes53(old53,5);extra53(0);if(!file53')
    controller_start=text.index('static BOOL has53(')
    child,controller=text[:controller_start],text[controller_start:]
    child=child.replace('bad,S[87]);','bad,S[87]);').replace('S[87]!=2','S[87]!=3')
    old='BYTE actual[5];DWORD n=0;BOOL read=ReadProcessMemory(process.hProcess,(void*)base53,actual,5,&n);'
    new='BYTE actual[8];BYTE original[8]={0x6b,0xc0,3,0x0f,0xaf,0xcb,3,0xc8},alternative[8]={0x8d,4,0x40,0x0f,0xaf,0xcb,3,0xc8};DWORD n=0;BOOL read=ReadProcessMemory(process.hProcess,(void*)base53,actual,8,&n);'
    assert controller.count(old)==1;controller=controller.replace(old,new)
    old='for(DWORD k=0;k<5;k++){((BYTE*)&J[p+24])[k]=actual[k];if(!read||n!=5||actual[k]!=(arm53?new53[k]:old53[k]))errors++;}'
    new='for(DWORD k=0;k<8;k++){((BYTE*)&J[p+24])[k]=actual[k];if(!read||n!=8||actual[k]!=(arm53==2?alternative[k]:original[k]))errors++;}'
    assert controller.count(old)==1;controller=controller.replace(old,new)
    controller=controller.replace('BYTE first=arm53?new53[0]:old53[0];','BYTE first=arm53==2?new53[0]:old53[0];')
    controller=controller.replace('DWORD expected=base53+(steps53?5:3);','DWORD expected=base53+(steps53==0?3:steps53==1?6:8);')
    controller=controller.replace('if(steps53==2)','if(steps53==3)')
    controller=controller.replace('S[82]-0x1b17c','S[82]-0x1b14a')
    # Timing is bounded separately; all events remain within the child we create.
    controller=controller.replace('GetTickCount()-started<120000','GetTickCount()-started<600000')
    output=ROOT/'DDRAW_function_timing_v53.c';assert not output.exists()
    put(output,(child+controller).encode())
    emit('DDRAW-function-timing-build.json',build(output,OUT/'DDRAW-function-timing-lab-r1'))
    emit('DDRAW-function-timing-predeclared.json',dict(
        source_sha256=sha(output),reference_source_sha256=sha(parent),new_proof_sha256=sha(OUT/'DDRAW-extra-1B14A-proof.json'),
        scope='Owned-memory native internal DDRAW function loop under own-child diagnostic debugger; not public API or global NT4 speed',
        CPU='Observed Am386-DX40 interpreter, dynamic recompiler disabled',
        addresses='Same loaded function, same caller and same live allocation within every matched group',
        dimensions=[[4,4],[17,13]],lengths=[64,256,1024],groups_per_cell=4,
        pairs=['AB-original-vs-both','AA-original','AA-both'],orders=['ABBA','BAAB'],
        records_per_boot=576,warmup_calls_per_sample=16,checks_outside_timed_loop=True,
        pixel_oracle='Closed-form repeated overlapping copy, including all padding and unused allocation bytes',
        measured_unit='Inclusive QPC ticks, PIT frequency 1193182; model cycles scaled by observed CPU frequency',
        all_outliers_retained=True,exclusive_IRQ_DPC_or_scheduler_time_not_subtracted=True,
        independent_boots_required=2,primary_dimensions=[[4,4]],primary_length=1024,
        acceptance=dict(median_saving_cycles_greater_than=1,
            bootstrap_median_lower95_greater_than=1,positive_group_fraction_at_least=.9,
            absolute_AA_group_p95_less_than_half_AB_median=True,errors_allowed=0,missing_records_allowed=0),
        bootstrap_draws=20000,bootstrap_seed=5301,
        new_window_RVA=0x1b14a,new_window_readback_bytes=8,expected_breakpoints=9,
        expected_single_steps=27,expected_faults=4,
        system_integration=False,system_admission_not_implied=True))
    print('Extra-window TF and controlled whole-function timing built, protocol fixed before measurements',flush=True)

if __name__=='__main__':main()
