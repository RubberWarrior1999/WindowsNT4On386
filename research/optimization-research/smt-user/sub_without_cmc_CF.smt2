; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let (($x59 (bvult old (_ bv1 32))))
(let (($x44 (= ((_ extract 32 32) (bvadd ((_ zero_extend 1) old) (_ bv4294967295 33))) (_ bv1 1))))
(= $x44 $x59))))
(check-sat)
