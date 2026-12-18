; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let (($x264 (= old (_ bv4294967295 32))))
(let ((?x99 (bvadd old (_ bv1 32))))
(let (($x166 (= ?x99 (_ bv0 32))))
(and (distinct $x166 $x264) true)))))
(check-sat)
