/* Observer-owned state only. No guest/cycle/state writes and no OS offsets. */
#include "v50_debit.h"
static int32_t v50_budget0,v50_budget1,v50_budget2;
static uint64_t v50_tsc0,v50_total,v50_fetch,v50_body,v50_epilogue,v50_unknown,v50_invalid,v50_steps;
static uint32_t v50_block_id;static int v50_dispatched,v50_initialized;static FILE*v50_file;
static void v50_flush(void){if(v50_file&&v50_block_id){fprintf(v50_file,"{\"type\":\"debit_block\",\"id\":%u,\"total\":%"PRIu64",\"fetch\":%"PRIu64",\"body\":%"PRIu64",\"epilogue\":%"PRIu64",\"unknown\":%"PRIu64",\"invalid_steps\":%"PRIu64",\"steps\":%"PRIu64"}\n",v50_block_id,v50_total,v50_fetch,v50_body,v50_epilogue,v50_unknown,v50_invalid,v50_steps);fflush(v50_file);}}
static void v50_begin(int32_t budget,uint64_t now){v50_budget0=budget;v50_tsc0=now;v50_dispatched=0;}
static void v50_dispatch(int32_t budget){v50_budget1=budget;v50_dispatched=1;}
static void v50_body_end(int32_t budget){v50_budget2=budget;}
static void v50_retire(int32_t budget,uint64_t now,uint32_t block,int active){
 if(!v50_initialized){v50_initialized=1;const char*p=getenv("NT4_V50_DEBITS");if(p)v50_file=fopen(p,"wx");}
 if(!v50_file)return;uint32_t current=v50_dispatched?(active?block:0):block;
 if(current!=v50_block_id){v50_flush();v50_total=v50_fetch=v50_body=v50_epilogue=v50_unknown=v50_invalid=v50_steps=0;v50_block_id=current;}
 if(!current)return;v50_partition r=v50_partition_debit(v50_budget0,v50_budget1,v50_budget2,budget,v50_tsc0,now,v50_dispatched);
 v50_total+=r.total;v50_fetch+=r.fetch;v50_body+=r.body;v50_epilogue+=r.epilogue;v50_unknown+=r.unknown;v50_invalid+=!r.valid;v50_steps++;
}
