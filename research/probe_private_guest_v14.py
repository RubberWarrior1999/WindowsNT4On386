"""Read-only RAM diagnostics for handles to the harness's own emulator child."""
import ctypes as C
from ctypes import wintypes as W
k=C.WinDLL('kernel32',use_last_error=True)
k.OpenProcess.argtypes=[W.DWORD,W.BOOL,W.DWORD];k.OpenProcess.restype=W.HANDLE
k.CloseHandle.argtypes=[W.HANDLE];k.CloseHandle.restype=W.BOOL
class MBI(C.Structure):
    _fields_=[('BaseAddress',C.c_void_p),('AllocationBase',C.c_void_p),('AllocationProtect',W.DWORD),
              ('PartitionId',W.WORD),('RegionSize',C.c_size_t),('State',W.DWORD),('Protect',W.DWORD),('Type',W.DWORD)]
k.VirtualQueryEx.argtypes=[W.HANDLE,C.c_void_p,C.POINTER(MBI),C.c_size_t];k.VirtualQueryEx.restype=C.c_size_t
k.ReadProcessMemory.argtypes=[W.HANDLE,C.c_void_p,C.c_void_p,C.c_size_t,C.POINTER(C.c_size_t)];k.ReadProcessMemory.restype=W.BOOL
def regions(handle):
    address=0
    while True:
        info=MBI()
        if not k.VirtualQueryEx(handle,address,C.byref(info),C.sizeof(info)):break
        base=info.BaseAddress or 0
        if info.State==0x1000:yield info
        following=base+info.RegionSize
        if following<=address:break
        address=following
def read(handle,address,size):
    buf=C.create_string_buffer(size);actual=C.c_size_t()
    if not k.ReadProcessMemory(handle,address,buf,size,C.byref(actual)):raise C.WinError(C.get_last_error())
    if actual.value!=size:raise ValueError('Short guest RAM read')
    return buf.raw
