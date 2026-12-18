#include <stdint.h>
#include <stddef.h>
typedef struct { uint32_t cr3; uint64_t hits; } p34_context;
typedef struct { uint32_t pc,cr3,id,n; uint8_t bytes[64]; uint64_t attempts,hits,mismatch,unreadable,overflow; p34_context contexts[16]; } nt4_p32_target;
_Static_assert(sizeof(nt4_p32_target)==376,"size");
_Static_assert(offsetof(nt4_p32_target,attempts)==80,"attempts");
_Static_assert(offsetof(nt4_p32_target,contexts)==120,"contexts");
