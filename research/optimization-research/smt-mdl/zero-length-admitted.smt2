; benchmark generated from python API
(set-info :status unknown)
(declare-fun Offset () (_ BitVec 32))
(declare-fun Length () (_ BitVec 32))
(assert
 (let (($x28 (= Offset (_ bv0 32))))
(let (($x27 (= Length (_ bv0 32))))
(and $x27 $x28))))
(check-sat)
