#include <stdint.h>
#include <stddef.h>
typedef struct {uint32_t pc,dir,teb,cpl,kind,n,phase;uint8_t bytes[8];uint64_t attempts,uds,dispatch_cycles,returns,return_ticks,first,last;int pending;uint64_t start;} p43_row;
_Static_assert(sizeof(p43_row)==112,"size");
_Static_assert(offsetof(p43_row,attempts)==40,"attempts");
_Static_assert(offsetof(p43_row,pending)==96,"pending");
_Static_assert(offsetof(p43_row,start)==104,"start");
