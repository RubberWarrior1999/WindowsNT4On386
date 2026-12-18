"""Fresh NT4 register-window proofs and separately labelled synthetic inputs."""
from v50_common import *
import importlib
from build_guest_v50 import build


def main():
    sys.dont_write_bytecode=True
    sys.path.append(str(ROOT.parent/'win2000-386-plan'))
    engine=importlib.import_module('synth_x86_perf_v61')
    engine.OUT=OUT/'multiply-SMT'
    cases=[('gdi32.dll',0x16d32,'8bc76bc0288bd603c63bf0','8d04bf8bd68d44c6003bf0'),
           ('comctl32.dll',0x37c54,'8bc669c0ffffff7f03c18d440004','8d4600c1e01f29f003c18d440004'),
           ('ddraw.dll',0x1b17c,'6bc00303f2','8d044003f2'),
           ('comdlg32.dll',0xba9d,'666bc9058d0455000000002bf83bfb','668d0c898d0455000000002bf83bfb')]
    records=[]
    for name,at,old,new in cases:
        path=REF/'consumer-images'/name;image=pe(path.read_bytes())
        assert image.get_data(at,len(bytes.fromhex(old))).hex()==old
        assert len(old)==len(new)
        proof=engine.prove(bytes.fromhex(old),bytes.fromhex(new))
        assert proof['proved'] and proof['precondition']=='true' and proof['precondition_feasible']
        records.append(dict(module=name,rva=at,old=old,new=new,proof=proof,image_sha256=sha(path),
                            exact_length=True,whole_function_and_code_observers_closed=False))
    negative=engine.prove(bytes.fromhex(cases[3][2]),bytes.fromhex(cases[3][3]).replace(b'\x66\x8d',b'\x90\x8d',1))
    assert not negative['proved'] and negative['result']=='sat'
    emit('multiply-window-proofs.json',dict(rows=records,negative_partial_register_mutation=negative,
        source_model_sha256=sha(engine.__file__),historical_methods_reused_not_certificates=True,
        no_new_discovery_claimed=True,installed=False))
    targets=[r for r in read(PREV/'observer-contract-r2.json')['targets']if r['kind']==5]
    put(OUT/'multiplication-targets.txt',''.join(f"{r['pc']:x} {len(bytes.fromhex(r['bytes']))} 5 {r['reg']} {r['width']} {r['bytes']}\n"for r in targets).encode())
    emit('multiply-profile-targets.json',dict(targets=targets,source_sha256=sha(PREV/'observer-contract-r2.json'),
         flags_readers_qualified_by=sha(OUT/'observer-host-qualification.json'),
         general_scheduler_qualification=False,only_four_target_instructions=True))
    arrays=[]
    for n,(_,_,a,b)in enumerate(cases):
        for arm,raw in enumerate([a,b]):
            arrays.append('static const BYTE C50code%d_%d[]={%s};'%(n,arm,','.join('0x'+raw[i:i+2]for i in range(0,len(raw),2))))
    fixture='\n'.join(arrays)+r'''
static DWORD C50in[8] __attribute__((used)),C50out[9] __attribute__((used)),C50saved __attribute__((used)),C50fn __attribute__((used));
static DWORD C50journal[8192];
static __attribute__((naked,noinline)) void C50capture(void){__asm__ volatile(
"pushfl;pushal;movl %esp,_C50saved;movl _C50in,%eax;movl _C50in+4,%ecx;movl _C50in+8,%edx;movl _C50in+12,%ebx;movl _C50in+20,%ebp;movl _C50in+24,%esi;movl _C50in+28,%edi;pushl $0x246;popfl;call *_C50fn;"
"movl %eax,_C50out;movl %ecx,_C50out+4;movl %edx,_C50out+8;movl %ebx,_C50out+12;movl %esp,_C50out+16;movl %ebp,_C50out+20;movl %esi,_C50out+24;movl %edi,_C50out+28;pushfl;popl _C50out+32;movl _C50saved,%esp;popal;popfl;ret;");}
static DWORD C50multiply(void){
 const BYTE* codes[4][2]={{C50code0_0,C50code0_1},{C50code1_0,C50code1_1},{C50code2_0,C50code2_1},{C50code3_0,C50code3_1}};
 DWORD sizes[4]={sizeof(C50code0_0),sizeof(C50code1_0),sizeof(C50code2_0),sizeof(C50code3_0)};
 DWORD seeds[12]={0,1,2,7,15,0x7fff,0xffff,0x7fffffff,0x80000000,0xffffffff,0x13579bdf,0x2468ace0};
 BYTE* code=VirtualAlloc(0,4096,MEM_COMMIT|MEM_RESERVE,PAGE_EXECUTE_READWRITE);if(!code||!VirtualLock(code,4096))return 1;
 DWORD n,c,a,i,count=0,bad=0,baseline[9];C50journal[0]=0x5003da7a;C50journal[4]=4;C50journal[5]=12;C50fn=(DWORD)code;
 for(c=0;c<4;c++)for(n=0;n<12;n++)for(a=0;a<2;a++){
  for(i=0;i<sizes[c];i++)code[i]=codes[c][a][i];code[sizes[c]]=0xc3;if(!FlushInstructionCache(GetCurrentProcess(),code,sizes[c]+1))bad++;
  C50in[0]=seeds[n];C50in[1]=(seeds[n]&0xffff)|0xa5a50000;C50in[2]=seeds[n]+0x2468ace0;C50in[3]=0x89abcdef;C50in[5]=0x5a5a5a5a;C50in[6]=seeds[n];C50in[7]=seeds[n];C50capture();
  DWORD p=64+count*16;C50journal[p]=c;C50journal[p+1]=n;C50journal[p+2]=a;C50journal[p+3]=seeds[n];C50journal[p+4]=C50saved;for(i=0;i<9;i++)C50journal[p+5+i]=C50out[i];C50journal[p+14]=C50fn;C50journal[p+15]=sizes[c];
  if(!a)for(i=0;i<9;i++)baseline[i]=C50out[i];else for(i=0;i<9;i++)if(baseline[i]!=C50out[i])bad++;
  if(C50out[4]!=C50saved)bad++;count++;
 }
 VirtualUnlock(code,4096);VirtualFree(code,0,MEM_RELEASE);C50journal[1]=count;C50journal[2]=bad;C50journal[3]=0x5003d00d;
 HANDLE f=CreateFileA("C:\\V50MUL.BIN",GENERIC_WRITE,FILE_SHARE_READ,0,CREATE_ALWAYS,0,0);DWORD written=0;BOOL ok=f!=INVALID_HANDLE_VALUE&&WriteFile(f,C50journal,sizeof(C50journal),&written,0)&&written==sizeof(C50journal)&&FlushFileBuffers(f);if(f!=INVALID_HANDLE_VALUE)CloseHandle(f);return bad+!ok;
}
'''
    source=(ROOT/'representative_v49_r4.c').read_text()
    tooltip=r'''
 tool.cbSize=40;tool.uFlags=TTF_IDISHWND|TTF_TRACK|TTF_ABSOLUTE;SendMessageA(tip,TTM_DELTOOLA,0,(LPARAM)&tool);SendMessageA(tip,TTM_ADDTOOLA,0,(LPARAM)&tool);
 for(i=0;i<8;i++){tool.lpszText=i&1?"aaaaaaaaaaaa bbbbbbbbbbbbb ccccccccccccc ddddddddddd":"one two three four five six seven eight nine ten";SendMessageA(tip,TTM_UPDATETIPTEXTA,0,(LPARAM)&tool);SendMessageA(tip,TTM_SETMAXTIPWIDTH,0,16+i*19);SendMessageA(tip,TTM_TRACKPOSITION,0,MAKELPARAM(20+i*7,20+i*3));SendMessageA(tip,TTM_TRACKACTIVATE,TRUE,(LPARAM)&tool);RedrawWindow(tip,0,0,RDW_INVALIDATE|RDW_UPDATENOW|RDW_ALLCHILDREN);Sleep(25);SendMessageA(tip,TTM_TRACKACTIVATE,FALSE,(LPARAM)&tool);}
'''
    source=source.replace(' DestroyWindow(edit);',tooltip+'\n DestroyWindow(edit);')
    source=source.replace('void WINAPI entry(void)',fixture+'\nvoid WINAPI entry(void)')
    source=source.replace('ddraw(w);DestroyWindow(w);','ddraw(w);issues+=C50multiply();DestroyWindow(w);')
    path=ROOT/'profile_multiply_v50.c';put(path,source.encode())
    print(build(path,OUT/'multiply-profile-lab-r1'))


if __name__=='__main__':main()
