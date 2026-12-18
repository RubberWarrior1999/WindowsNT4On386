; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let ((?x99 (bvadd old (_ bv1 32))))
(and (distinct ?x99 (_ bv1 32)) true)))
(check-sat)
