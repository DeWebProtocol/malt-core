package protocol

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/dewebprotocol/malt-core/engine"
	cid "github.com/ipfs/go-cid"
)

func TestStreamedBatchMatchesJSON(t *testing.T) {
	target := cid.MustParse("bafkqaaa")
	for _, size := range []int{0, 1, 3071, 3072, 3073, 6145} {
		data := bytes.Repeat([]byte{0xff}, size)
		nodes := []AuthenticationNode{{Reference: []byte{7}, Cells: [][]byte{nil, {}, data}}}
		b := AuthenticationBatch{Profile: AuthenticationBatchProfile, TransactionID: "tx", Base: "base", Root: "root", Candidates: []AuthenticationCandidate{
			{Previous: "prev", Profile: AuthenticationProfile, Root: "first", State: engine.State{Entries: []engine.Entry{{Label: data, Target: target}}, PayloadCID: target}, Nodes: nodes},
			{Root: "second", Nodes: nodes},
			{Root: "root", State: engine.State{Entries: []engine.Entry{}}, Nodes: nodes},
		}}
		want, err := json.Marshal(b)
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := writeBatchJSON(&got, b); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatalf("JSON differs for %d byte fields", size)
		}
	}
}
