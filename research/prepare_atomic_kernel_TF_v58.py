"""Whole selected XADD TF with live-helper context sampling, not stale stack."""
from v58_common import *

def main():
    s=(ROOT/'atomic_kernel_v58.c').read_text().replace("'X','A','K'","'X','T','K'")
    s=s.replace('static DWORD KernelTarget58[4];','static volatile DWORD TraceCount58,Ready58,Stopped58,CallPc58;\nstatic DWORD KernelTarget58[4];')
    anchor=' if(r->Flags&6)return 1;'
    hook=''' if(Active58&&r->Code==0x80000004){
  DWORD pc=c->Eip,legal=pc==RecoverPc58||pc==CallPc58||pc==Fn58+128;
  for(DWORD k=0;k<UnitLegalCount58[Version58];k++)if(pc==Fn58+UnitLegal58[Version58][k])legal=1;
  for(DWORD k=0;k<HelperLegalCount58;k++)if(pc==0x801f2c40+HelperLegal58[k])legal=1;
  if(!legal||c->Cs!=8||c->Ss!=0x10||TraceCount58>=1260){Errors58|=0x200;c->EFlags&=~0x100;Active58=0;return 0;}
  if(pc==0x801f2cbd){volatile DWORD*p=(volatile DWORD*)(Source58-168);for(DWORD k=0;k<32;k++)Snapshot58[k]=p[k];Ready58++;}
  if(pc==RecoverPc58){c->EFlags&=~0x100;Active58=0;Stopped58++;}else c->EFlags|=0x100;
  DWORD at=1024+TraceCount58*12;J58[at]=(J58[25]-64)/128;J58[at+1]=pc;J58[at+2]=c->EFlags;J58[at+3]=c->Eax;J58[at+4]=c->Ecx;J58[at+5]=c->Edx;J58[at+6]=c->Ebx;J58[at+7]=c->Esp;J58[at+8]=c->Ebp;J58[at+9]=c->Esi;J58[at+10]=c->Edi;J58[at+11]=c->Cs;
  TraceCount58++;J58[3]=TraceCount58;return 0;
 }
'''
    assert s.count(anchor)==1;s=s.replace(anchor,hook+anchor)
    s=s.replace('movl $2f,_RecoverPc58;','movl $2f,_RecoverPc58;movl $1f,_CallPc58;')
    s=s.replace('popfl;call *_Fn58;','popfl;1:call *_Fn58;')
    old=' "movl _Source58,%%esi;subl $168,%%esi;movl $_Snapshot58,%%edi;movl $32,%%ecx;rep movsl;"\n'
    assert s.count(old)==1;s=s.replace(old,'')
    s=s.replace('J58+8192','J58+900')
    s=s.replace('for(DWORD arithmetic=0;arithmetic<4','for(DWORD arithmetic=2;arithmetic<4').replace('for(DWORD kind=0;kind<5','for(DWORD kind=0;kind<1').replace('DWORD id=arithmetic*15+kind*3+version','DWORD id=(arithmetic-2)*3+version')
    s=s.replace('if(kind==4)SourceFlags58&=~0x200;','SourceFlags58|=0x100;')
    s=s.replace('Active58=1;Thrown58=0;invoke58();Active58=0;','Ready58=Stopped58=0;J58[a+105]=TraceCount58;Active58=1;Thrown58=0;invoke58();Active58=0;J58[a+106]=TraceCount58;J58[a+107]=Stopped58;J58[a+108]=Ready58;if(Stopped58!=1||Ready58!=1)Errors58|=0x400;')
    put(ROOT/'atomic_kernel_TF_v58.c',s.encode())
    b=(ROOT/'build_atomic_kernel_v58.py').read_text().replace('atomic-kernel-probe-r1','atomic-kernel-TF-probe-r1').replace('atomic_kernel_v58.c','atomic_kernel_TF_v58.c').replace('V58XA.SYS','V58XT.SYS').replace('V58AtomicR1','V58AtomicTFR1').replace('V58XAL.BIN','V58XTL.BIN').replace('V58XAK.BIN','V58XTK.BIN')
    anchor="    put(dest/'atomic_kernel_units_v58.h',header.encode());"
    addition='''    md=Cs(CS_ARCH_X86,CS_MODE_32)
    unit_legal=[[i.address for i in md.disasm(x,0)]for x in bodies]
    helper=(ROOT/'performance-v56/context-LEA/resident-helper-original.bin').read_bytes();helper_legal=[i.address for i in md.disasm(helper,0)]
    header+='static const DWORD UnitLegalCount58[3]={'+','.join(str(len(x))for x in unit_legal)+'};\\n'
    header+='static const DWORD UnitLegal58[3][64]={'+','.join('{'+','.join(map(str,x))+'}'for x in unit_legal)+'};\\n'
    header+='static const DWORD HelperLegalCount58='+str(len(helper_legal))+';\\nstatic const DWORD HelperLegal58['+str(len(helper_legal))+']={'+','.join(map(str,helper_legal))+'};\\n'
'''
    assert b.count(anchor)==1;b=b.replace(anchor,addition+anchor)
    b=b.replace("replace('L58[68]!=6','L58[68]!=60')","replace('L58[68]!=6','L58[68]!=6')")
    b=b.replace('expected_cases=60','expected_cases=6,arithmetic_indices=[2,3],trace_record_words=12,trace_start_DWORD=1024,trace_cap=1260,code_receipt_start_DWORD=900')
    b=b.replace('expected_noncontinuable_exceptions=24','expected_noncontinuable_exceptions=0,live_context_capture_PC=0x801f2cbd,TF_stop_at_own_caller=True,source_TF_set_and_only_own_stop_clears_it=True')
    b=b.replace("scope='Complete selected XADD fallback components using real canonical NT4 helper and native MM/error unwinding, own RAM only; not complete CPU selector or optimized kernel image.'","scope='Whole selected XADD original/EA/EA_FLAGS single-step in actual NT4, real helper and own kernel RAM; snapshot128B at live helperF2CBD, no post-return dead-context identity requirement. Native handler re-armsTF and clears it only at own stop. Six new TF cases, no normal60 replay.'")
    put(ROOT/'build_atomic_kernel_TF_v58.py',b.encode())
    emit('atomic-kernel-TF-derivation.json',dict(time_UTC=utcnow(),source_sha256=sha(Path(__file__)),driver_source_sha256=sha(ROOT/'atomic_kernel_TF_v58.c'),builder_sha256=sha(ROOT/'build_atomic_kernel_TF_v58.py'),new_live_context_and_debug_obligation=True,prior_normal60_not_replayed=True,original_negative_sha256=sha(OUT/'atomic-kernel386-r1-analysis.json'),no_native_experiment_started=True))
    print('Six new whole-XADD TF cases derived; live context at actual canonical helperF2CBD')

if __name__=='__main__':main()
