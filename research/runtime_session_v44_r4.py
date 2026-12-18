"""Fresh r4 session cohort, preserving r2/r3 evidence and media."""
from v44_common import *
import runtime_session_v44 as previous,inspect

if __name__=='__main__':
    source=inspect.getsource(previous.main).replace("'session-lab-r3'","'session-lab-r4'").replace('performance-v44-B9','performance-v44-B10').replace("cohort.prepare('am386-dx40','9')","cohort.prepare('am386-dx40','10')").replace('normal-session','normal-session-r4')
    scope=dict(previous.__dict__);exec(compile(source,'<independent r4 normal session>','exec'),scope);scope['main']()
