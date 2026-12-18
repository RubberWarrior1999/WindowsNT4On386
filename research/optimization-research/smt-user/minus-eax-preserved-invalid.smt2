; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let ((?x9 (bvadd old (_ bv4294967295 32))))
(and (distinct ?x9 (_ bv4294967295 32)) true)))
(check-sat)
