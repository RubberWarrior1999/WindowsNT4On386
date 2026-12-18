from v48_common import *
import run_pretrace_v48 as prior,inspect

def main():
    code=inspect.getsource(prior.main).replace("OUT/('pretrace-'+mode)","OUT/('pretrace-'+mode+'-r3')")
    code=code.replace("shutil.copytree(source,vm);", "shutil.copytree(source,vm);shutil.copytree(ROOT/'superopt-v32/profile-runtime/emulator52/roms',vm/'roms');")
    code=code.replace("'pretrace-'+mode+'-result.json'","'pretrace-'+mode+'-r3-result.json'")
    scope=dict(prior.__dict__);exec(code,scope);scope['main']('baseline')
if __name__=='__main__':main()
