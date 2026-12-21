package tas

import (
	"errors"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

func sampleServices() Services {
	return Services{
		OIR:        "off",
		Barring:    Barring{Callers: []string{"123"}, Prefixes: []string{"09"}},
		CUG:        CUG{Groups: []CUGGroup{{Index: 1, Network: "001", Interlock: 42}}},
		Alerting:   FlexAlert{Members: []string{"234"}},
		Identities: []string{"+345"},
	}
}

func editServices(v Services) {
	v.Barring.Callers[0] = "456"
	v.Barring.Prefixes[0] = "00"
	v.CUG.Groups[0].IncomingBarred = true
	v.Alerting.Members[0] = "567"
	v.Identities[0] = "+678"
}

func TestServiceProfileIsolation(t *testing.T) {
	store, err := OpenStore(filepath.Join(t.TempDir(), "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	want := sampleServices()
	assertProfile := func(source string, got Services) {
		t.Helper()
		got.Updated = time.Time{}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("%s changed shared profile: %+v", source, got)
		}
	}
	check := func(source string) {
		t.Helper()
		v, ok := store.Get("a", Services{})
		if !ok {
			t.Fatal("profile missing")
		}
		assertProfile(source, v)
	}
	input := sampleServices()
	fallback, ok := store.Get("a", input)
	if ok {
		t.Fatal("unexpected explicit profile")
	}
	editServices(fallback)
	assertProfile("defaults", input)

	if err := store.Set("a", input); err != nil {
		t.Fatal(err)
	}
	editServices(input)
	check("Set input")
	v, _ := store.Get("a", Services{})
	editServices(v)
	check("Get")
	v, _ = store.Export("a")
	editServices(v)
	check("Export")
	v = sampleServices()
	if err := store.SetReplicated("a", v); err != nil {
		t.Fatal(err)
	}
	editServices(v)
	check("replication input")

	notified := make(chan Services, 1)
	store.OnSet = func(_ string, v Services) { notified <- v }
	var retained Services
	saved, err := store.update("a", Services{}, func(current *Services) error {
		retained = *current
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	editServices(saved)
	check("update result")
	editServices(retained)
	check("retained edit")
	select {
	case notice := <-notified:
		assertProfile("notification", notice)
		editServices(notice)
		check("observer")
	case <-time.After(3 * time.Second):
		t.Fatal("missing notification")
	}
}

func TestServiceProfileRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "services.json")
	s, err := OpenStore(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("a", sampleServices()); err != nil {
		t.Fatal(err)
	}
	before, _ := s.Get("a", Services{})
	// The reference copy must be independent even on the pre-fix store.
	want := sampleServices()
	want.Updated = before.Updated
	reject := errors.New("reject")
	for _, step := range []string{"edit", "validation", "publish"} {
		t.Run(step, func(t *testing.T) {
			// Start each case from the same committed data even on a failing build.
			s, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			if step == "publish" {
				s.path = filepath.Join(path, "cannot-create")
			}
			_, err = s.update("a", Services{}, func(v *Services) error {
				editServices(*v)
				switch step {
				case "edit":
					return reject
				case "validation":
					v.CUG.Groups[0].Interlock = -1
				}
				return nil
			})
			s.path = path
			if err == nil || (step == "edit" && !errors.Is(err, reject)) || (step == "publish" && !errors.Is(err, errPersistServices)) {
				t.Fatalf("unexpected error %v", err)
			}
			onDisk, err := OpenStore(path)
			if err != nil {
				t.Fatal(err)
			}
			for _, st := range []*Store{s, onDisk} {
				got, ok := st.Get("a", Services{})
				if !ok || !reflect.DeepEqual(got, want) {
					t.Fatalf("failed edit changed state: %+v", got)
				}
			}
		})
	}
}

func TestServiceProfileConcurrentReaders(t *testing.T) {
	s, err := OpenStore(filepath.Join(t.TempDir(), "services.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Set("a", sampleServices()); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 8 {
		wg.Go(func() {
			<-start
			for range 100 {
				v, _ := s.Get("a", Services{})
				if i%2 == 0 {
					editServices(v)
				} else if v.CUG.Groups[0].IncomingBarred || v.Barring.Prefixes[0] != "09" {
					t.Error("reader saw another reader's uncommitted changes")
					return
				}
			}
		})
	}
	close(start)
	wg.Wait()
}
