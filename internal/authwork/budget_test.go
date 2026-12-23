package authwork

import "testing"

func TestBudget(t *testing.T) {
	var b Budget
	if b.Add(2, ^uint64(0)) != ErrLimit {
		t.Fatal("overflow accepted")
	}
	if b.Add(4, MaxBytes/4) != nil || b.Add(1, 1) != ErrLimit {
		t.Fatal("incorrect limit")
	}
}
