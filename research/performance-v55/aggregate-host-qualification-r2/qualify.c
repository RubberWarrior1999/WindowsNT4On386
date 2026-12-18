
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <assert.h>
static uint32_t v49_block,cpl55;static unsigned cache55;static int cache_readable55=1;
static unsigned char region1[4]={0x66,0xb8,0x10,0},region2[1]={0x90};
static uint32_t p44_cpl(void){return cpl55;}
static int p34_byte(uint32_t pc,uint32_t dir,uint8_t*byte){
 (void)dir;if(pc==0x801f2b90U){*byte=0x9c;return 1;}if(pc==0x801f9c90U){*byte=cache55;return cache_readable55;}if(pc>=0x10000&&pc<0x10004){*byte=region1[pc-0x10000];return 1;}
 if(pc==0x20000){*byte=region2[0];return 1;}return 0;
}
#include "v55_aggregate.h"
int main(void){
 unsigned char before[4];memcpy(before,region1,4);v49_block=1;cpl55=3;
 for(unsigned n=0;n<100;n++){v55_begin(0x10000,0x30000);v55_dispatch_done(3+n%5,n%13==0);v55_commit();}
 assert(v55_nb==1);assert(v55_buckets[0].attempts==100&&v55_buckets[0].completed==92&&v55_buckets[0].faults==8);
 assert(v55_buckets[0].body==500&&v55_buckets[0].min==3&&v55_buckets[0].max==7);
 region1[0]^=1;v55_begin(0x10000,0x30000);v55_dispatch_done(999,0);v55_commit();region1[0]^=1;
 assert(v55_buckets[0].mismatch==1&&v55_buckets[0].attempts==100);
 v49_block=2;cpl55=0;
 for(unsigned n=0;n<17;n++){v55_begin(0x20000,0x30000);v55_dispatch_done(2,0);v55_commit();}
 v55_begin(0x20000,0x30000);v55_dispatch_done(-1,1);v55_commit();
 assert(v55_nb==2&&v55_buckets[1].attempts==18&&v55_buckets[1].completed==17&&v55_buckets[1].faults==1&&v55_buckets[1].body==34);
 assert(v55_negative_body==1);v55_nb=4096;v55_phase=v49_block=3;
 v55_begin(0x10000,0x30000);assert(v55_overflow==1&&v55_current==-1);v55_nb=2;
 for(int k=0;k<5;k++){cache55=k;cache_readable55=k!=4;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,0);v55_commit();}
 cache55=1;cache_readable55=1;v55_begin(0x801f2b90U,0x30000);v55_dispatch_done(3,1);v55_commit();
 assert(v55_nb==3);for(int k=0;k<5;k++){assert(v55_buckets[2].cache_attempts[k]==(k==1?2:1));assert(v55_buckets[2].cache_completed[k]==1);}

 assert(!memcmp(before,region1,4)&&region2[0]==0x90);v49_block=0;v55_begin(0x33333,0x30000);v55_flush();
 printf("{\"passed\":true,\"attested_attempts\":124,\"completion_no_abort\":114,\"faults\":10,\"body_debit\":552,\"mismatch_rejected\":true,\"negative_debit_preserved\":true,\"overflow_preserved\":true,\"guest_fixture_unchanged\":true}\n");
 return 0;
}
