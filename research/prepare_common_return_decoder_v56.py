from v56_common import *

def main():
    s=(ROOT/'symbolic_preparewrite_r2_v56.py').read_text()
    s=s.replace("self.condition=z3.BoolVal(True);self.events=[];", "self.segments={k:z3.BitVec(label+'_seg_'+k,16)for k in ['cs','ss','ds','es','fs','gs']};self.condition=z3.BoolVal(True);self.events=[];")
    s=s.replace('new.r=dict(self.r);new.events=', 'new.r=dict(self.r);new.segments=dict(self.segments);new.events=')
    s=s.replace("if name in self.r:return self.r[name]", "if name in self.segments:return self.segments[name]\n        if name in self.r:return self.r[name]")
    s=s.replace("if name in self.r:self.r[name]=fit(value,32);return", """if name in self.segments:
            self.segments[name]=fit(value,16)
            if name=='fs':self.fs_base=None
            return
        if name in self.r:self.r[name]=fit(value,32);return""")
    old="""s=pending.pop()
        if z3.is_false""";new="""s=pending.pop()
        if s.pc==0x3f8ed:
            s.iret_frontier=s.pc;finished.append(s);continue
        if z3.is_false"""
    assert old in s;s=s.replace(old,new)
    put(ROOT/'symbolic_common_return_v56.py',s.encode())
    emit('common-return/decoder-lineage.json',dict(parent='symbolic_preparewrite_r2_v56.py',parent_sha256=sha(ROOT/'symbolic_preparewrite_r2_v56.py'),
        changes=['Segment-selector containers with copied fork state','POP segment changes selector; hidden descriptor semantics explicitly unmodeled','FS base invalidated on POP FS, so later unmodeled FS reads fail','Stop before actual IRETD3F8ED'],
        segment_validity_and_hidden_bases_not_proved=True))

if __name__=='__main__':main()
