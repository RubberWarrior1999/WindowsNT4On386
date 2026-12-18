"""Independent supplemental pass; retain the original full-CD audit results."""
import audit_boolean_v24 as audit
from boolean_v24 import advanced_proposals,ROOT
if __name__=='__main__':
    audit.DEST=ROOT/'boolean-v24/advanced';audit.proposals=advanced_proposals;audit.main()
