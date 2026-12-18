
typedef struct{uint32_t pc,reg,width,kind,n;uint8_t bytes[32];}v48_target;
static v48_target v48_targets[16];static int v48_n,v48_init;static uint64_t v48_steps,v48_events;static FILE*v48_file;
static void v48_pre(uint32_t pc,uint32_t dir){
 if(!v48_init){v48_init=1;const char*cfg=getenv("NT4_V48_TARGETS"),*out=getenv("NT4_V48_PRETRACE");if(cfg&&out){FILE*f=fopen(cfg,"rb");if(f){while(v48_n<16){v48_target*t=&v48_targets[v48_n];char hex[65];if(fscanf(f,"%x %u %u %u %u %64s",&t->pc,&t->reg,&t->width,&t->kind,&t->n,hex)!=6)break;if(t->reg>7||t->n>32||strlen(hex)!=t->n*2)break;for(unsigned j=0;j<t->n;j++){unsigned x=0;sscanf(hex+j*2,"%2x",&x);t->bytes[j]=x;}v48_n++;}fclose(f);v48_file=fopen(out,"wb");}}}
 if(!v48_file||!v48_n)return;v48_steps++;if(!(v48_steps&((1u<<20)-1)))fflush(v48_file);
 for(int id=0;id<v48_n;id++){v48_target*t=&v48_targets[id];if(t->pc!=pc)continue;int match=1;for(unsigned j=0;j<t->n;j++){uint8_t x;if(!p34_byte(pc+j,dir,&x)||x!=t->bytes[j]){match=0;break;}}if(!match)continue;
  if(v48_events++>=20000){if(v48_events==20001){fprintf(v48_file,"{\"truncated\":true}\n");fflush(v48_file);}return;}
  uint32_t regs[8]={EAX,ECX,EDX,EBX,ESP,EBP,ESI,EDI},operand=0,value=0,ok=0;
  if(t->kind==0){if(p44_u32(ESP,dir,&operand))ok=p44_u32(operand,dir,&value);}else{value=regs[t->reg];if(t->width==16)value&=65535;ok=1;}
  p44_identity x=p44_identify(dir);
  fprintf(v48_file,"{\"id\":%d,\"pc\":%u,\"cr3\":%u,\"tsc\":%" PRIu64 ",\"cpl\":%u,\"operand\":%u,\"value\":%u,\"readable\":%u,\"regs\":[",id,pc,dir,tsc,p44_cpl(),operand,value,ok);
  for(int k=0;k<8;k++)fprintf(v48_file,"%s%u",k?",":"",regs[k]);
  fprintf(v48_file,"],\"identity\":[%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u,%u]}\n",x.pe,x.vm,x.selector,x.kthread,x.eprocess,x.pid,x.tid,x.pbirthlo,x.pbirthhi,x.tbirthlo,x.tbirthhi,x.status);fflush(v48_file);
 }
}
