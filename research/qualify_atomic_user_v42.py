"""Exclude known kernel images from the broad PE extension screen."""
from atomic_ras_v42 import *

def main():
    raw=json.loads((OUT/'current-user-sites.json').read_text())
    inv=json.loads((ROOT/'superopt-v40/eleven-selector-inventory.json').read_text())
    kernel={r['module'].removeprefix('up-') for r in inv['rows'] if not r['user_image']}
    kernel.update(['ntoskrnl.exe','ntkrnlmp.exe','win32k.sys','vga.dll','hal.dll','halmps.dll','halapic.dll'])
    def excluded(path):
        name=path.rsplit('/',1)[-1].lower()
        return name in kernel or '/DRIVERS/' in path.upper()
    result=dict(raw)
    result['excluded_known_kernel_images']=[r for r in raw['images'] if excluded(r['path'])]
    result['images']=[r for r in raw['images'] if not excluded(r['path'])]
    result['sites']=[r for r in raw['sites'] if not excluded(r['guest_path'])]
    result['status_counts']=dict(collections.Counter(r['status'] for r in result['sites']))
    result['classification']='User-image candidates by path, PE flags and exclusion of known kernel modules; execution privilege still requires runtime observation'
    save('qualified-user-sites.json',result)
    print('Qualified',len(result['sites']),'user-image candidates; excluded',len(result['excluded_known_kernel_images']),'known kernel images')

if __name__=='__main__':main()
