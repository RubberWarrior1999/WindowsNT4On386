from storage_v53 import preflight
import storage_v50 as parent
from v53_common import OUT
sparse_estimate=parent.sparse_estimate
def sparse_clone(source,destination):
    previous=parent.OUT
    try:parent.OUT=OUT;return parent.sparse_clone(source,destination)
    finally:parent.OUT=previous
