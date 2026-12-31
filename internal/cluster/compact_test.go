package cluster

import (
	"encoding/json"
	"testing"
)

func TestCompactLegSubscribers(t *testing.T) {
	c := &Cluster{}
	payload := json.RawMessage(`"compact"`)
	item := Item{NS: "calls/test", Key: "leg", Node: "edge", Rev: 123, Exp: 456, Data: payload}
	items := []Item{{NS: "other"}, item, {NS: "calls/test", Key: "unreadable"}, {NS: "calls/test", Key: "tomb", Del: true}}
	c.LegacyLegs(func(it Item) (json.RawMessage, bool) {
		if it.NS != item.NS || it.Del {
			return nil, true
		}
		if it.Key != item.Key {
			return nil, false
		}
		return json.RawMessage(`"full"`), true
	})
	// A reader that joins later repairs from the same immutable batch.
	for _, old := range []bool{false, true, false} {
		l := &link{compactLegs: !old, out: make(chan *Frame, 1)}
		c.sendItems(l, items)
		frame := <-l.out
		got := frame.Items
		size, data := 4, `"compact"`
		if old {
			size, data = 3, `"full"`
		}
		if len(got) != size || got[0].NS != "other" || !got[size-1].Del || string(got[1].Data) != data ||
			got[1].Key != item.Key || got[1].Node != item.Node || got[1].Rev != item.Rev || got[1].Exp != item.Exp || got[1].Del {
			t.Fatalf("old=%v items=%+v", old, got)
		}
	}
}
