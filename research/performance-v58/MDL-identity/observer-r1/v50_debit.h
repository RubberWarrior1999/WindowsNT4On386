#include <stdint.h>
typedef struct {uint64_t total,fetch,body,epilogue,unknown;int valid;} v50_partition;
static v50_partition v50_partition_debit(int32_t begin,int32_t dispatch,int32_t body_end,int32_t end,uint64_t first_tsc,uint64_t last_tsc,int dispatched){
 v50_partition r={0,0,0,0,0,0};if(last_tsc<first_tsc)return r;r.total=last_tsc-first_tsc;
 int64_t all=(int64_t)begin-end,f=(int64_t)begin-dispatch,b=(int64_t)dispatch-body_end,e=(int64_t)body_end-end;
 if(!dispatched||all<0||f<0||b<0||e<0||(uint64_t)all!=r.total){r.unknown=r.total;return r;}
 r.fetch=f;r.body=b;r.epilogue=e;r.valid=1;return r;
}
