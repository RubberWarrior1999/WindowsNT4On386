; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (and (distinct (bvand (bvadd old (_ bv1 32)) (_ bv4294967040 32)) (_ bv0 32)) true))
(check-sat)
