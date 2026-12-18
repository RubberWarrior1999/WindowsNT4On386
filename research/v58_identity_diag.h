/* Passive NT4-only diagnostic of the unchanged p44 identity acceptance gates.
 * Raw candidates are diagnostic fields, never promoted to qualified identity.
 */
typedef struct {uint32_t reason,read_mask,raw[20],qualified_status,agree;} v58_identity_diag;
static v58_identity_diag v58_identity;
static int v58_id_read(v58_identity_diag*d,uint32_t index,uint32_t address,uint32_t dir){
 uint32_t value=0;if(!p44_u32(address,dir,&value))return 0;d->raw[index]=value;d->read_mask|=1U<<index;return 1;
}
static v58_identity_diag v58_identify_diagnostic(uint32_t dir,p44_identity*original){
 v58_identity_diag d;memset(&d,0,sizeof(d));
 d.raw[0]=!!(cr0&1);d.raw[1]=d.raw[0]&&!!(cpu_state.eflags&VM_FLAG);d.raw[2]=!!(cr0&0x80000000U);d.raw[3]=p44_cpl();
 #define V58_STOP(reason_code) do{d.reason=(reason_code);goto finish;}while(0)
 #define V58_READ(index,address,reason_code) do{if(!v58_id_read(&d,(index),(address),dir))V58_STOP(reason_code);}while(0)
 if(!d.raw[0])V58_STOP(1);if(d.raw[1])V58_STOP(2);if(!d.raw[2])V58_STOP(3);
 V58_READ(4,0xffdff124U,4);uint32_t k=d.raw[4];if(k<0x80000000U)V58_STOP(5);
 V58_READ(5,k,6);if((d.raw[5]&255)!=6)V58_STOP(7);
 V58_READ(6,k+0x44,8);uint32_t p=d.raw[6];if(p<0x80000000U)V58_STOP(9);
 V58_READ(7,p,10);if((d.raw[7]&255)!=3)V58_STOP(11);
 V58_READ(8,k+0x1e0,12);V58_READ(9,k+0x1e4,13);if(!d.raw[8])V58_STOP(14);if(!d.raw[9])V58_STOP(15);
 V58_READ(10,p+0x94,16);if(d.raw[10]!=d.raw[8])V58_STOP(17);
 if(d.raw[3]==3){V58_READ(11,cpu_state.seg_fs.base+0x20,18);V58_READ(12,cpu_state.seg_fs.base+0x24,19);
  if(d.raw[11]!=d.raw[8])V58_STOP(20);if(d.raw[12]!=d.raw[9])V58_STOP(21);}
 V58_READ(13,p+0x80,22);V58_READ(14,p+0x84,23);V58_READ(15,k+0x1b0,24);V58_READ(16,k+0x1b4,25);
 uint64_t pb=((uint64_t)d.raw[14]<<32)|d.raw[13],tb=((uint64_t)d.raw[16]<<32)|d.raw[15];
 if(!pb)V58_STOP(26);if(tb<pb)V58_STOP(27);
 d.qualified_status=1;
 finish:d.agree=d.qualified_status==original->status;
 #undef V58_STOP
 #undef V58_READ
 return d;
}
static void v58_identity_capture(uint32_t dir,p44_identity*original){v58_identity=v58_identify_diagnostic(dir,original);}
static void v58_identity_print(FILE*f){
 fprintf(f,",\"identity_diagnostic\":{\"version\":58,\"reason\":%u,\"read_mask\":%u,\"qualified_status\":%u,\"agrees_with_original\":%u,\"raw\":[",v58_identity.reason,v58_identity.read_mask,v58_identity.qualified_status,v58_identity.agree);
 for(int i=0;i<20;i++)fprintf(f,"%s%u",i?",":"",v58_identity.raw[i]);fprintf(f,"]}");
}
