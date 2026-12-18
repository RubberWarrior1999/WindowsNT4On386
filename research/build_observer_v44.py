"""Private v44 observer; PE/VM/CPL and birth-token-qualified return identities."""
from v44_common import *
import build_observer_v43 as prior,inspect

IDENTITY=r'''
typedef struct { uint32_t pe,vm,selector,kthread,eprocess,pid,tid,pbirthlo,pbirthhi,tbirthlo,tbirthhi,status; } p44_identity;
static p44_identity p44_last_identity;
static int p44_u32(uint32_t address,uint32_t dir,uint32_t*value){uint8_t*b=(uint8_t*)value;for(int i=0;i<4;i++)if(!p34_byte(address+i,dir,b+i))return 0;return 1;}
static uint32_t p44_cpl(void){return !(cr0&1)?0:(cpu_state.eflags&VM_FLAG)?3:CPL;}
static p44_identity p44_identify(uint32_t dir){
 p44_identity x;memset(&x,0,sizeof(x));x.pe=!!(cr0&1);x.vm=x.pe&&!!(cpu_state.eflags&VM_FLAG);x.selector=CS;
 if(!x.pe||x.vm||!(cr0&0x80000000U))return x;
 uint32_t k,p,h,pid,tid,tebpid,tebtid;
 if(!p44_u32(0xffdff124U,dir,&k)||k<0x80000000U||!p44_u32(k,dir,&h)||(h&255)!=6||!p44_u32(k+0x44,dir,&p)||p<0x80000000U||!p44_u32(p,dir,&h)||(h&255)!=3)return x;
 if(!p44_u32(k+0x1e0,dir,&pid)||!p44_u32(k+0x1e4,dir,&tid)||!pid||!tid||!p44_u32(p+0x94,dir,&h)||h!=pid)return x;
 if(p44_cpl()==3&&(!p44_u32(cpu_state.seg_fs.base+0x20,dir,&tebpid)||!p44_u32(cpu_state.seg_fs.base+0x24,dir,&tebtid)||tebpid!=pid||tebtid!=tid))return x;
 if(!p44_u32(p+0x80,dir,&x.pbirthlo)||!p44_u32(p+0x84,dir,&x.pbirthhi)||!p44_u32(k+0x1b0,dir,&x.tbirthlo)||!p44_u32(k+0x1b4,dir,&x.tbirthhi))return x;
 uint64_t pb=((uint64_t)x.pbirthhi<<32)|x.pbirthlo,tb=((uint64_t)x.tbirthhi<<32)|x.tbirthlo;
 if(!pb||tb<pb)return x;
 x.kthread=k;x.eprocess=p;x.pid=pid;x.tid=tid;x.status=1;return x;
}
'''

def header():
    h=(ROOT/'ud_profiler_v43.h').read_text(encoding='utf-8')
    h=IDENTITY+h
    h=h.replace('uint64_t start;} p43_row;','uint64_t start;p44_identity identity;} p43_row;')
    h=h.replace('uint32_t stage=0,magic=0;','p44_identity identity=p44_identify(dir);uint32_t stage=0,magic=0;')
    h=h.replace('r->n==n&&!memcmp(r->bytes,b,n)','r->n==n&&!memcmp(r->bytes,b,n)&&!memcmp(&r->identity,&identity,sizeof(identity))')
    h=h.replace('memcpy(r->bytes,b,n);p43_next','memcpy(r->bytes,b,n);r->identity=identity;p43_next')
    h=h.replace('cpu_state.seg_fs.base,CS&3,99','cpu_state.seg_fs.base,p44_cpl(),99').replace('uint32_t cpl=CS&3,teb=','uint32_t cpl=p44_cpl(),teb=')
    h=h.replace('p43_last_cpl=cpl;p43_last_dir=dir;p43_last_teb=teb;','p43_last_cpl=cpl;p43_last_dir=dir;p43_last_teb=teb;if(context_changed)p44_last_identity=p44_identify(dir);')
    h=h.replace('if(cpl==3&&p43_pending&&context_changed)','if(cpl==3&&!p44_last_identity.vm&&p44_last_identity.status&&p43_pending&&context_changed)')
    h=h.replace('if(r->dir==dir&&r->teb==teb){','if(r->dir==dir&&r->teb==teb&&!memcmp(&r->identity,&p44_last_identity,sizeof(p44_identity))){')
    h=h.replace('r->pending&&r->cpl==3','r->pending&&r->cpl==3&&!r->identity.vm&&r->identity.status')
    h=h.replace('\\"version\\":43','\\"version\\":44')
    # The full identity is captured from the compiler-checked live arrays.
    # Historical JSONL format remains a prefix summary, not the identity source.
    return h

def main():
    h=header();put(OUT/'observer-source-r2/ud_profiler_v44.h',h.encode())
    src=inspect.getsource(prior.main)
    src=src.replace("dest=OUT/os.environ.get('V43_OBSERVER_DIR','observer-r3');h=(ROOT/'ud_profiler_v43.h').read_text(encoding='utf-8')","dest=OUT/'observer-r2';h=HEADER44")
    scope=dict(prior.__dict__,OUT=OUT,HEADER44=h,emit=emit)
    if not (OUT/'observer-r2/86Box.exe').exists():
        exec(compile(src,'<v44 mode and generation observer>','exec'),scope);scope['main']()
    assert sha(OUT/'observer-r2/nt4_profile_v32.h')==read(OUT/'observer-r2/manifest.json')['header_sha256']
    emit('observer-r2-v44-contract.json',dict(exe_sha256=sha(OUT/'observer-r2/86Box.exe'),PE='CR0.PE',VM='cpu_state.eflags VM_FLAG (upper flags representation)',CPL='real=0; V86=3; protected=CPL descriptor cache macro',
       context_key=['CR3','FS','KTHREAD','EPROCESS','PID','TID','process birth token','thread birth token'],identity_only_for_exact_NT4_layout=True,
       identity_status='runtime cross-validation plus candidate/query-path layout; constructor/lifetime closure still audited separately',
       return_on_unreadable_identity='UNKNOWN, never matched by CR3+TEB alone',inclusive_span_only=True,full_exclusive_UD_CPU_cost='NOT_YET_CERTIFIED',calibration_required=True))

if __name__=='__main__':main()
