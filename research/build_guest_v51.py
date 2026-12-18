from v51_common import *
import build_guest_v50 as builder
def main():
    builder.OUT=OUT;builder.PREV=ROOT/'performance-v49'
    record=builder.build(Path(sys.argv[1]).resolve(),OUT/sys.argv[2]);print(record,flush=True)
if __name__=='__main__':main()
