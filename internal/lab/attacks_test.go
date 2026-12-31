package lab

import (
	"io"
	"log/slog"
	"os"
	"testing"

	"github.com/aks3090/weightlease/internal/check"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

// Each defense must be the one that stops its attack, and removing it alone
// must let the attack through. The second half is what shows it matters.
func TestAttacks(t *testing.T) {
	for _, a := range Attacks() {
		t.Run(a.Name, func(t *testing.T) {
			t.Parallel()
			r, err := Execute(a)
			if err != nil {
				t.Fatal(err)
			}
			if !r.OK() {
				t.Errorf("defended: %v (want %s)\nablated: %v (want attacker success)", r.Defended, a.Defense, r.Ablated)
			}
		})
	}
}

func TestOneAttackPerDefense(t *testing.T) {
	seen := map[check.Name]string{}
	for _, a := range Attacks() {
		if other, dup := seen[a.Defense]; dup {
			t.Errorf("%s and %s both exercise %s", a.Name, other, a.Defense)
		}
		seen[a.Defense] = a.Name
	}
}
