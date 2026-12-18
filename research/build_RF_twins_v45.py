"""Matched observer/no-observer links; all shared build inputs are read-only."""
from v45_common import *
import build_rva_profiler_v32 as base,subprocess,re,shlex

def main():
    dest=OUT/'RF-twins';dest.mkdir(exist_ok=True);lines=(base.BUILD/'build.ninja').read_text().splitlines();cache=(base.BUILD/'CMakeCache.txt').read_text()
    cc=re.search(r'^CMAKE_C_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();cxx=re.search(r'^CMAKE_CXX_COMPILER:[^=]+=(.+)$',cache,re.M)[1].strip();env=dict(os.environ,PATH=str(Path(cc).parent)+';'+os.environ.get('PATH',''))
    objects={};inputs=[]
    for row in read(REF/'observer-r2/manifest.json')['inputs']:
        source=Path(row['source']);assert sha(source)==row['sha256'];file=source.name;_,flags=base.block(lines,'src/cpu/CMakeFiles/cpu.dir/'+file+'.obj');obj=dest/(file+'.obj')
        result=subprocess.run([cc]+base.args(flags['DEFINES'])+base.args(flags['FLAGS'])+base.args(flags['INCLUDES'])+['-c',str(source),'-o',str(obj)],cwd=base.BUILD,env=env,capture_output=True);put(dest/(file+'-compile.log'),result.stdout+result.stderr);assert result.returncode==0
        objects[str(REF/'observer-r2'/(file+'.obj')).replace('\\','/')]=str(obj).replace('\\','/');inputs.append(dict(source=str(source),sha256=sha(source),object_sha256=sha(obj)))
    _,flags=base.block(lines,'src/86Box.exe');rsp=(REF/'observer-r2/link.rsp').read_text();assert all(rsp.count(path)==1 for path in objects)
    for name,new_rsp in [('observed',rsp),('unobserved',rsp)]:
        if name=='unobserved':
            for old,new in objects.items():new_rsp=new_rsp.replace(old,new)
        response=dest/(name+'.rsp');put(response,new_rsp.encode());result=subprocess.run([cxx]+base.args(flags.get('FLAGS',''))+base.args(flags.get('LINK_FLAGS',''))+['@'+str(response),'-o',str(dest/(name+'.exe'))],cwd=base.BUILD,env=env,capture_output=True);put(dest/(name+'-link.log'),result.stdout+result.stderr);assert result.returncode==0
    common=[]
    for line in rsp.splitlines():
        p=Path(line.strip('"'))
        if p.suffix.lower()=='.obj'and str(p).replace('\\','/')not in objects:common.append(dict(path=str(p),sha256=sha(p)))
    emit('RF-twins.json',dict(inputs=inputs,common_objects=common,common_object_count=len(common),observed_sha256=sha(dest/'observed.exe'),unobserved_sha256=sha(dest/'unobserved.exe'),identical_non_CPU_inputs=True,original_shared_build_modified=False))
    print('Matched RF twins linked',len(common),'common objects',flush=True)

if __name__=='__main__':main()
