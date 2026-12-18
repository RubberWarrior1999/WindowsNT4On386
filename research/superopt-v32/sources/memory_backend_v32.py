"""Independent permission/COW research interface. No OS transformation enabled."""
from memory_atomic_backends_v32 import Page,access
RELEASE_ENABLED=False
def admit_transformation(*args,**kwargs):
 return dict(approved=False,reason='Full x86/NT memory-event and exception-context equivalence not yet certified; the pure backend cannot opt in to this backend.')
