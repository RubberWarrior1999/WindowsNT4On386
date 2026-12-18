/* NT4-only independent owner identity. Legacy p44 remains byte-identical.
 * APC execution context and owning process are recorded separately.
 * Offsets are bound to this NT4 image, not another Windows version.
 */
typedef struct {p44_identity identity;uint32_t reason,read_mask,raw[16],legacy_relation;} v58_owner_record;
static v58_owner_record v58_owner;
static int v58_owner_read(v58_owner_record*d,uint32_t index,uint32_t address,uint32_t dir){
 uint32_t value=0;if(!p44_u32(address,dir,&value))return 0;d->raw[index]=value;d->read_mask|=1U<<index;return 1;
}
static v58_owner_record v58_identify_owner(uint32_t dir,p44_identity*legacy){
 v58_owner_record d;memset(&d,0,sizeof(d));p44_identity*x=&d.identity;x->pe=!!(cr0&1);x->vm=x->pe&&!!(cpu_state.eflags&VM_FLAG);x->selector=CS;
 #define V58_OWNER_STOP(code) do{d.reason=(code);goto finish;}while(0)
 #define V58_OWNER_READ(index,address,code) do{if(!v58_owner_read(&d,(index),(address),dir))V58_OWNER_STOP(code);}while(0)
 if(!x->pe||x->vm||!(cr0&0x80000000U))V58_OWNER_STOP(1);
 V58_OWNER_READ(0,0xffdff124U,2);uint32_t k=d.raw[0];if(k<0x80000000U)V58_OWNER_STOP(3);
 V58_OWNER_READ(1,k,3);if((d.raw[1]&255)!=6)V58_OWNER_STOP(3);
 V58_OWNER_READ(2,k+0x44,4);uint32_t apc=d.raw[2];if(apc<0x80000000U)V58_OWNER_STOP(4);
 V58_OWNER_READ(3,apc,4);if((d.raw[3]&255)!=3)V58_OWNER_STOP(4);
 V58_OWNER_READ(4,apc+0x94,5);if(!d.raw[4])V58_OWNER_STOP(5);
 V58_OWNER_READ(5,k+0x1e0,6);V58_OWNER_READ(6,k+0x1e4,6);if(!d.raw[5]||!d.raw[6])V58_OWNER_STOP(6);
 V58_OWNER_READ(7,k+0x22c,7);uint32_t owner=d.raw[7];if(owner<0x80000000U)V58_OWNER_STOP(8);
 V58_OWNER_READ(8,owner,9);if((d.raw[8]&255)!=3)V58_OWNER_STOP(9);
 V58_OWNER_READ(9,owner+0x94,10);if(d.raw[9]!=d.raw[5])V58_OWNER_STOP(10);
 V58_OWNER_READ(10,owner+0x80,11);V58_OWNER_READ(11,owner+0x84,11);V58_OWNER_READ(12,k+0x1b0,11);V58_OWNER_READ(13,k+0x1b4,11);
 x->pbirthlo=d.raw[10];x->pbirthhi=d.raw[11];x->tbirthlo=d.raw[12];x->tbirthhi=d.raw[13];
 uint64_t pb=((uint64_t)x->pbirthhi<<32)|x->pbirthlo,tb=((uint64_t)x->tbirthhi<<32)|x->tbirthlo;if(!pb||tb<pb)V58_OWNER_STOP(12);
 if(p44_cpl()==3){V58_OWNER_READ(14,cpu_state.seg_fs.base+0x20,13);V58_OWNER_READ(15,cpu_state.seg_fs.base+0x24,13);
  if(d.raw[14]!=d.raw[5]||d.raw[15]!=d.raw[6])V58_OWNER_STOP(13);}
 x->kthread=k;x->eprocess=owner;x->pid=d.raw[5];x->tid=d.raw[6];x->status=1;
 finish:
 if(!legacy->status)d.legacy_relation=2;
 else d.legacy_relation=x->status&&x->kthread==legacy->kthread&&x->eprocess==legacy->eprocess&&x->pid==legacy->pid&&x->tid==legacy->tid&&x->pbirthlo==legacy->pbirthlo&&x->pbirthhi==legacy->pbirthhi&&x->tbirthlo==legacy->tbirthlo&&x->tbirthhi==legacy->tbirthhi;
 #undef V58_OWNER_STOP
 #undef V58_OWNER_READ
 return d;
}
static void v58_owner_capture(uint32_t dir,p44_identity*legacy){v58_owner=v58_identify_owner(dir,legacy);}
static void v58_owner_print(FILE*f){
 p44_identity*x=&v58_owner.identity;
 fprintf(f,",\"owner_identity58\":{\"schema\":\"NT4-owner-58\",\"reason\":%u,\"read_mask\":%u,\"legacy_relation\":%u,\"APC_process\":%u,\"APC_PID\":%u,\"identity\":[%u,%u,%u,%u,%u,%u,%u,%u,%u],\"raw\":[",v58_owner.reason,v58_owner.read_mask,v58_owner.legacy_relation,v58_owner.raw[2],v58_owner.raw[4],x->kthread,x->eprocess,x->pid,x->tid,x->pbirthlo,x->pbirthhi,x->tbirthlo,x->tbirthhi,x->status);
 for(int i=0;i<16;i++)fprintf(f,"%s%u",i?",":"",v58_owner.raw[i]);fprintf(f,"]}");
}
