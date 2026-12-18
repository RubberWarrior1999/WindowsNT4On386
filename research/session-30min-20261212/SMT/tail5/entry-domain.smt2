; benchmark generated from python API
(set-info :status unknown)
(declare-fun S30tail_flags () (_ BitVec 32))
(assert
 (and (= (bvand S30tail_flags (_ bv4294963496 32)) (_ bv0 32)) (= (bvand S30tail_flags (_ bv2 32)) (_ bv2 32))))
(check-sat)
