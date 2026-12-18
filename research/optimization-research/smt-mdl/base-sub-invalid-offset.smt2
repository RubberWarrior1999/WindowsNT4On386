; benchmark generated from python API
(set-info :status unknown)
(declare-fun VA () (_ BitVec 32))
(declare-fun Offset () (_ BitVec 32))
(assert
 (let (($x25 (bvule Offset (_ bv4095 32))))
(and $x25 (and (distinct (bvsub VA Offset) (bvand VA (_ bv4294963200 32))) true))))
(check-sat)
