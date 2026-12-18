; benchmark generated from python API
(set-info :status unknown)
(declare-fun old () (_ BitVec 32))
(assert
 (let (($x86 (and (distinct (bvand (bvxor (bvxor old (_ bv4294967295 32)) (bvadd old (_ bv4294967295 32))) (_ bv16 32)) (_ bv0 32)) true)))
(let (($x47 (= (bvand old (_ bv15 32)) (_ bv0 32))))
(= $x47 $x86))))
(check-sat)
