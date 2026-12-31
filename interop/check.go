// Run from a checkout of named-data/ndnd, with restart.json as the argument.
package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	enc "github.com/named-data/ndnd/std/encoding"
	svs "github.com/named-data/ndnd/std/ndn/svs/v3"
	"os"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func main() {
	input, err := os.ReadFile(os.Args[1])
	check(err)
	var fixture struct{ Wire map[string]string }
	check(json.Unmarshal(input, &fixture))
	for k, n := range map[string]int{"local": 2, "remote": 3, "merged": 3} {
		raw, err := hex.DecodeString(fixture.Wire[k])
		check(err)
		data, err := svs.ParseSvsData(enc.NewBufferView(raw), false)
		check(err)
		if data.StateVector == nil || len(data.StateVector.Entries) != n || !bytes.Equal(data.Bytes(), raw) {
			panic("round trip failed: " + k)
		}
		if k == "merged" {
			a := data.StateVector.Entries[0]
			if a.Name.String() != "/lab/a" || len(a.SeqNoEntries) != 2 || a.SeqNoEntries[0].SeqNo != 9 || a.SeqNoEntries[1].BootstrapTime != 1700000200 || a.SeqNoEntries[1].SeqNo != 1 {
				panic("epoch mismatch")
			}
		}
	}
	fmt.Println("NDNd decoded and re-encoded all three vectors byte-for-byte")
}
