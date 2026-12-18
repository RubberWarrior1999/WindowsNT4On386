; benchmark generated from python API
(set-info :status unknown)
(declare-fun CF_in () Bool)
(declare-fun old () (_ BitVec 32))
(assert
 (let (($x44 (= ((_ extract 32 32) (bvadd ((_ zero_extend 1) old) (_ bv4294967295 33))) (_ bv1 1))))
(and (distinct $x44 CF_in) true)))
(check-sat)
