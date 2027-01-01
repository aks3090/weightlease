package explore

import (
	"io"
	"log/slog"
	"os"
	"testing"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	os.Exit(m.Run())
}

func TestExplore(t *testing.T) {
	rep, err := Explore(Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d runs over %v injection points", rep.Runs, rep.Points)
	for i, v := range rep.Violations {
		if i == 20 {
			t.Errorf("... and %d more", len(rep.Violations)-i)
			break
		}
		t.Errorf("VIOLATION %s", v)
	}
}
