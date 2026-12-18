"""Same audit with PE parsing restricted to directories used by the analysis."""
from atomic_ras_v42 import *

def main():
    original=pefile.PE
    class AnalysisPE(original):
        def __init__(self,*args,**kwargs):
            requested=kwargs.get('fast_load',False)
            kwargs['fast_load']=True
            super().__init__(*args,**kwargs)
            if not requested:
                self.parse_data_directories(directories=[0,1,3,5,6,10,13])
    # The full metadata parser spent time decoding unrelated resources. Directory
    # bounds remain in OPTIONAL_HEADER; imports/debug/exports/fixups are parsed.
    pefile.PE=AnalysisPE
    save('scanner-contract.json',dict(full_metadata_attempt='INTERRUPTED_NOT_A_COMPLETED_AUDIT',
         analysis_directories=[0,1,3,5,6,10,13],all_directory_bounds_retained=True,
         resource_payloads_not_interpreted=True,unresolved_code_references_still_block_promotion=True))
    try:scan();historical()
    finally:pefile.PE=original
    print('Directory-selective complete user-image scan finished')

if __name__=='__main__':main()
