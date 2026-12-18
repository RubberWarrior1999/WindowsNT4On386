from v49_common import *
import urllib.request,datetime,re
def get(url):
 req=urllib.request.Request(url,headers={'User-Agent':'NT4-local-research-v49','Accept':'application/vnd.github+json'if'api.github'in url else'text/html'})
 with urllib.request.urlopen(req,timeout=40)as r:return r.read()
def main():
    urls={'releases':'https://api.github.com/repos/86Box/86Box/releases?per_page=10','master':'https://api.github.com/repos/86Box/86Box/commits/master','IMUL':'https://www.scs.stanford.edu/05au-cs240c/lab/i386/IMUL.htm'};rows=[]
    for name,url in urls.items():
        raw=get(url);path=OUT/'external-sources'/(name+('.html'if name=='IMUL'else'.json'));put(path,raw);rows.append(dict(url=url,path=str(path),sha256=sha(path)))
    releases=read(OUT/'external-sources/releases.json');later=[dict(tag=r['tag_name'],published=r['published_at'],url=r['html_url'],prerelease=r['prerelease'])for r in releases if r['tag_name']not in['v6.0','v6.0-beta']and r['published_at']>read(PREV/'official-v6-release.json')['published_at']]
    h=(OUT/'external-sources/IMUL.html').read_text();underlines=re.findall(r'<(?:u|U)>(.*?)</(?:u|U)>',h,re.S)
    emit('external-source-check.json',dict(sources=rows,later_releases=later,latest_pinned_source_commit=read(OUT/'external-sources/master.json')['sha'],later_source_not_executed=True,manual_underlined_fragments=underlines,checked_at_UTC=datetime.datetime.now(datetime.timezone.utc).isoformat(),nothing_published_or_sent=True))
    print('Official later releases:',later,'manual underline:',underlines,flush=True)
if __name__=='__main__':main()
