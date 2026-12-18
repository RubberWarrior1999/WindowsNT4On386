from v54_common import *
from storage_vm_v53 import sparse_estimate

def preflight(estimate,large=False):return budget(estimate,large)
def sparse_clone(*args,**kwargs):raise RuntimeError('Reuse the verified private set; do not create a second VM')
