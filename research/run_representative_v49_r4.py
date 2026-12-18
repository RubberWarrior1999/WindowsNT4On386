from v49_common import *
import run_timing_v49 as runner,inspect
def main():
    code=inspect.getsource(runner.main).replace('timing-lab-r2','representative-lab-r4').replace('-v49timing','-v49representative')
    code=code.replace("from runtime_atomic_v43 import summary","os.environ['NT4_V49_TARGETS']=str(OUT/'consumer-targets.txt')\n    from runtime_atomic_v43 import summary")
    code=code.replace("rep='2'","rep='4'").replace('V49TIME.BIN','V49WORK.BIN').replace("'timing-'+mode+'-result.json'","'representative-r4-result.json'").replace("'v49 timing '","'v49 representative '")
    scope=dict(runner.__dict__);exec(code,scope);scope['main']('on')
if __name__=='__main__':main()
