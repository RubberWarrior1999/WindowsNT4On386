from cas_fast_v20 import *
from cas_syscall_lab import BASE
import prepare_cas_lab as prep
import sys
def main():
    kind=sys.argv[1];assert kind in ['seh386','seh486','base386','perf386']
    folder=STUDY/('prepared-'+kind);folder.mkdir(exist_ok=True);(folder/'user').mkdir(exist_ok=True)
    payload=RELEASE if kind=='base386' else STUDY
    m={}
    for rel,key in [('ntoskrnl.exe','kernel'),('user/kernel32.dll','user')]:
        source=(BASE/rel).read_bytes();b=(payload/rel).read_bytes();(folder/rel).write_bytes(b);m[key]=dict(source_sha256=sha(source),output_sha256=sha(b))
    (folder/'cas-study.json').write_text(json.dumps(m,indent=2)+'\n')
    if kind.startswith('seh'):bench=ROOT/'cas-tests-v20';meta='guest-tests.json'
    else:bench=ROOT/'cas-measure-v19-v20';meta='benchmark.json'
    shutil.copyfile(bench/'winlogon.exe',folder/'user/winlogon.exe');shutil.copyfile(bench/meta,folder/'benchmark.json')
    prep.OUT=folder;sys.argv=[sys.argv[0],'cas-fast-'+kind];prep.main(baseline_config='86box-v19.cfg')
if __name__=='__main__':main()
