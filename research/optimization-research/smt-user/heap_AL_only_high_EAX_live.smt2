; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (and (distinct (bvand (bvadd old (_ bv4294967295 32)) (_ bv4294967040 32)) (_ bv4294967040 32)) true))
(check-sat)
