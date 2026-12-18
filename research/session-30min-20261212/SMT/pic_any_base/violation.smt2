; benchmark generated from python API
(set-info :status unknown)
(declare-fun module_base () (_ BitVec 32))
(assert
 (let (($x571 (and (distinct (bvadd (bvadd module_base (_ bv1012519 32)) (_ bv4294173613 32)) (bvadd module_base (_ bv218836 32))) true)))
(let (($x1200 (or $x571)))
(and true $x1200))))
(check-sat)
