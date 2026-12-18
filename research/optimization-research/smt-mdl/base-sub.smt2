; benchmark generated from python API
(set-info :status unknown)
(declare-fun VA () (_ BitVec 32))
(declare-fun Offset () (_ BitVec 32))
(assert
 (and (= Offset (bvand VA (_ bv4095 32))) (and (distinct (bvsub VA Offset) (bvand VA (_ bv4294963200 32))) true)))
(check-sat)
