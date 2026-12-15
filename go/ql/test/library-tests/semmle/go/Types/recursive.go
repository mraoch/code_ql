package main

type MutualRecursive1 interface {
	M() interface{ MutualRecursive2 }
}

type MutualRecursive2 interface {
	M() interface{ MutualRecursive1 }
}

type Recursive1 interface {
	M(interface{ Recursive1 })
}

type Recursive2 interface {
	M() interface{ Recursive2 }
}

func f_rec_1() {
	type R interface {
		M() interface{ R }
	}
	var _ R
}

func f_rec_2() {
	type R interface {
		M() interface{ R }
		N()
	}
	var _ R
}
