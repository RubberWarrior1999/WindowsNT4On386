"""Fetch the official emulator release and pinned sources into a private directory."""
from v48_common import *
import urllib.request,zipfile
def get(url):
    req=urllib.request.Request(url,headers={'User-Agent':'NT4-v48-local-research','Accept':'application/vnd.github+json'})
    with urllib.request.urlopen(req,timeout=30)as r:return r.read()
def main():
    base='https://api.github.com/repos/86Box/86Box';release=json.loads(get(base+'/releases/tags/v6.0'))
    emit('official-v6-release.json',release)
    asset=next(a for a in release['assets']if a['name'].startswith('86Box-Windows-64-')and a['name'].endswith('.zip'))
    folder=OUT/'official-v6';folder.mkdir(exist_ok=True);archive=folder/asset['name']
    if not archive.exists():put(archive,get(asset['browser_download_url']))
    actual=sha(archive);digest=asset.get('digest')
    if digest:assert digest=='sha256:'+actual
    ref=json.loads(get(base+'/git/ref/tags/v6.0'));obj=ref['object']
    if obj['type']=='tag':obj=json.loads(get(base+'/git/tags/'+obj['sha']))['object']
    assert obj['type']=='commit';commit=obj['sha']
    root=(folder/'app').resolve();root.mkdir(exist_ok=True)
    with zipfile.ZipFile(archive)as z:
        assert z.testzip()is None
        for i in z.infolist():
            target=(root/i.filename).resolve();assert target==root or root in target.parents
            if not i.is_dir():put(target,z.read(i))
    sources=[]
    for name in ['src/cpu/386.c','src/cpu/386_dynarec.c','src/cpu/386_common.c','src/cpu/x86_ops_mul.h']:
        path=folder/'source'/name;url='https://raw.githubusercontent.com/86Box/86Box/'+commit+'/'+name;put(path,get(url));sources.append(dict(path=str(path),url=url,sha256=sha(path)))
    exes=list(root.rglob('86Box.exe'));assert len(exes)==1
    emit('official-provenance.json',dict(tag='v6.0',commit=commit,release_url=release['html_url'],asset_URL=asset['browser_download_url'],asset_digest=digest,
        archive_sha256=actual,exe=str(exes[0]),exe_sha256=sha(exes[0]),sources=sources,Windows95_media_downloaded=False))
    print('Official release verified and isolated',commit,exes[0],flush=True)
if __name__=='__main__':main()
