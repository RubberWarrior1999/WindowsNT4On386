"""Offline process, module and stack evidence from an isolated guest capture."""
from pathlib import Path
import sys,json,struct
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT.parent/'xp486-cpuid/tools/python'))
import pefile

class Capture:
    def __init__(self,label,payload_dir=None):
        self.payload_dir=payload_dir or ROOT/'kernel-386-v14'
        self.folder=ROOT/'reports'/label;self.data=(self.folder/'guest-ram.bin').read_bytes()
        self.summary=json.loads((self.folder/'result.json').read_text());self.base=int(self.summary['kernel_base'],16)
        self.pe=pefile.PE(data=(self.payload_dir/'ntoskrnl.exe').read_bytes())
        self.ex={x.name.decode():self.base+x.address for x in self.pe.DIRECTORY_ENTRY_EXPORT.symbols if x.name}
    def physical(self,a,c=0x30000):
        d=struct.unpack_from('<I',self.data,c+(a>>22)*4)[0]
        if not d&1:raise ValueError('PDE absent '+hex(a))
        if d&0x80:at=(d&0xffc00000)+(a&0x3fffff)
        else:
            t=struct.unpack_from('<I',self.data,(d&0xfffff000)+((a>>12)&1023)*4)[0]
            if not t&0x801:raise ValueError('PTE neither present nor transition '+hex(a))
            at=(t&0xfffff000)+(a&4095)
        if at>=len(self.data):raise ValueError('Outside captured RAM')
        return at
    def read(self,a,n,c=0x30000):
        b=bytearray()
        while n:
            k=min(n,4096-(a&4095));at=self.physical(a,c);assert at+k<=len(self.data)
            b.extend(self.data[at:at+k]);a+=k;n-=k
        return bytes(b)
    def val(self,a,c=0x30000):return struct.unpack('<I',self.read(a,4,c))[0]
    def modules(self):
        manifest=json.loads((self.payload_dir/'ntoskrnl.exe.manifest.json').read_text())
        head=self.base+manifest['module_list_rva'];node=self.val(head);seen=set();rows=[]
        while node!=head and node not in seen and len(rows)<100:
            seen.add(node)
            length=struct.unpack('<H',self.read(node+0x2c,2))[0]
            assert length<1024
            name=self.read(self.val(node+0x30),length).decode('utf-16-le')
            rows.append({'name':name,'base':hex(self.val(node+0x18)),'size':hex(self.val(node+0x20))})
            node=self.val(node)
        return rows
    def processes(self):
        ep=self.val(self.ex['PsInitialSystemProcess']);seen=set();rows=[]
        while ep and ep not in seen and len(rows)<100:
            if self.read(ep,1)!=b'\x03':break
            seen.add(ep);name=self.read(ep+0x1dc,16).split(b'\0')[0].decode('ascii','replace');cr3=self.val(ep+0x18)
            row={'name':name,'eprocess':hex(ep),'cr3':hex(cr3),'status':hex(self.val(ep+0x68)),'threads':[]}
            head=ep+0x50;node=self.val(head);nodes=set()
            while node!=head and node not in nodes and len(nodes)<100:
                nodes.add(node);th=node-0x1a4;end=self.val(th+0x18);ks=self.val(th+0x28)
                tr={'ethread':hex(th),'state':self.read(th+0x2d,1)[0],'kernel_stack':hex(ks),'initial_stack':hex(end)}
                try:
                    tr['user_eip']=hex(self.val(end-0x94));esp=self.val(end-0x88);tr['user_esp']=hex(esp)
                    tr['user_stack']=[hex(v) for v in struct.unpack('<12I',self.read(esp,48,cr3))]
                except (ValueError,struct.error):pass
                try:tr['kernel_stack_words']=[hex(v) for v in struct.unpack('<64I',self.read(ks,256))]
                except (ValueError,struct.error):pass
                row['threads'].append(tr);node=self.val(node)
            rows.append(row);ep=self.val(ep+0x98)-0x98
        return rows

def main():
    c=Capture(sys.argv[1]);result={}
    for name,method in [('modules',c.modules),('processes',c.processes)]:
        try:result[name]=method()
        except Exception as e:result[name+'_error']=str(e)
    result['bugcheck']=c.summary.get('bugcheck')
    if result['bugcheck'] and int(result['bugcheck'][1],16):
        try:result['bugcheck_arg1_first24']=c.read(int(result['bugcheck'][1],16),24).hex()
        except Exception:pass
    path=c.folder/'runtime-analysis.json';path.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='processes'},indent=2))
    for p in result.get('processes',[]):print(p['name'],p['status'],'threads',len(p['threads']))
if __name__=='__main__':main()
