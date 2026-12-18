; benchmark generated from python API
(set-info :status unknown)
(declare-fun Offset () (_ BitVec 32))
(declare-fun Length () (_ BitVec 32))
(assert
 (let ((?x50 (bvadd (bvmul (_ bv4 32) (bvlshr (bvadd (bvsub Length (_ bv1 32)) Offset) (_ bv12 32))) (_ bv32 32))))
(let ((?x14 (bvlshr (bvadd (bvand (bvsub Length (_ bv1 32)) (_ bv4095 32)) Offset) (_ bv12 32))))
(let ((?x21 (bvor (bvand ?x14 (_ bv4294901760 32)) (bvand (bvadd ?x14 (bvlshr (bvsub Length (_ bv1 32)) (_ bv12 32))) (_ bv65535 32)))))
(let (($x48 (= Offset (_ bv0 32))))
(let (($x27 (= Length (_ bv0 32))))
(and $x27 $x48 (and (distinct (bvadd (bvmul (_ bv4 32) ?x21) (_ bv32 32)) ?x50) true))))))))
(check-sat)
