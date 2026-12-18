; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let (($x146 (= old (_ bv1 32))))
(let ((?x9 (bvadd old (_ bv4294967295 32))))
(let (($x24 (= ?x9 (_ bv0 32))))
(and (distinct $x24 $x146) true)))))
(check-sat)
