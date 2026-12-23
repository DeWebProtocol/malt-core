package protocol

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
)

// writeBatchJSON follows the struct field order of json.Marshal. Only scalar
// values go through json.Marshal. Base64 fields flow through fixed scratch
// space even when a single label or cell accounts for most of the message.
func writeBatchJSON(dst io.Writer, b AuthenticationBatch) error {
	w := bufio.NewWriter(dst)
	var scratch [4096]byte
	var err error
	scalar := func(v any) {
		if err != nil {
			return
		}
		var raw []byte
		raw, err = json.Marshal(v)
		if err == nil {
			_, err = w.Write(raw)
		}
	}
	binaryField := func(data []byte) {
		if data == nil {
			w.WriteString("null")
			return
		}
		w.WriteByte('"')
		for len(data) > 0 {
			n := min(len(data), len(scratch)/4*3)
			base64.StdEncoding.Encode(scratch[:], data[:n])
			if _, e := w.Write(scratch[:base64.StdEncoding.EncodedLen(n)]); e != nil {
				err = e
				return
			}
			data = data[n:]
		}
		w.WriteByte('"')
	}
	w.WriteString(`{"profile":`)
	scalar(b.Profile)
	w.WriteString(`,"transaction_id":`)
	scalar(b.TransactionID)
	w.WriteString(`,"base":`)
	scalar(b.Base)
	w.WriteString(`,"root":`)
	scalar(b.Root)
	w.WriteString(`,"candidates":[`)
	for i, c := range b.Candidates {
		if i > 0 {
			w.WriteByte(',')
		}
		w.WriteByte('{')
		if c.Previous != "" {
			w.WriteString(`"previous":`)
			scalar(c.Previous)
			w.WriteByte(',')
		}
		w.WriteString(`"profile":`)
		scalar(c.Profile)
		w.WriteString(`,"root":`)
		scalar(c.Root)
		w.WriteString(`,"state":{"descriptor":`)
		scalar(c.State.Descriptor)
		w.WriteString(`,"entries":`)
		if c.State.Entries == nil {
			w.WriteString("null")
		} else {
			w.WriteByte('[')
			for j, e := range c.State.Entries {
				if j > 0 {
					w.WriteByte(',')
				}
				w.WriteString(`{"label":`)
				binaryField(e.Label)
				w.WriteString(`,"target":`)
				scalar(e.Target)
				w.WriteByte('}')
			}
			w.WriteByte(']')
		}
		w.WriteString(`,"payload_cid":`)
		scalar(c.State.PayloadCID)
		w.WriteString(`},"nodes":[`)
		for j, n := range c.Nodes {
			if j > 0 {
				w.WriteByte(',')
			}
			w.WriteString(`{"reference":`)
			binaryField(n.Reference)
			w.WriteString(`,"cells":[`)
			for k, cell := range n.Cells {
				if k > 0 {
					w.WriteByte(',')
				}
				binaryField(cell)
			}
			w.WriteString("]}")
		}
		w.WriteString("]}")
	}
	w.WriteString("]}")
	if err != nil {
		return err
	}
	return w.Flush()
}
