#include <stdint.h>
#include <stddef.h>
#include "C:/Users/user/Downloads/86box-eisa-master-local/source/src/include/86box/cpu_events.h"
typedef struct { uint32_t regs[8];uint8_t tag[8];void*ea_seg;uint32_t eaaddr;int flags_op;uint32_t flags_res,flags_op1,flags_op2,pc;} prefix;
_Static_assert(offsetof(prefix,pc)==68,"pc");
_Static_assert(offsetof(cpu_events_t,halted)==28,"halted");
