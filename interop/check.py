"""Produce the fixture independently with python-ndn, then check Rust."""
import json
from pathlib import Path
from subprocess import run
import sys

from ndn.encoding import Name
from ndn.app_support.svs_v3 import (
    encode_state_vector, decode_state_vector, merge_state_vectors, missing_ranges,
)

fixture = Path(__file__).with_name("restart.json")
cases = {
    "local": [("/lab/a", 1700000000, 7), ("/lab/zz", 1700000001, 4)],
    "remote": [("/lab/a", 1700000000, 9), ("/lab/a", 1700000200, 1),
               ("/lab/a/b", 1700000010, 256), ("/lab/zz", 1700000001, 2)],
}
states = {k: {(Name.to_bytes(node), boot): seq for node, boot, seq in rows}
          for k, rows in cases.items()}
local, remote = states.values()
states["merged"] = merge_state_vectors(local, remote)
wires = {k: encode_state_vector(v).hex() for k, v in states.items()}
for k, wire in wires.items():
    assert decode_state_vector(bytes.fromhex(wire)) == states[k]
gaps = [{"nameTlv": Name.to_bytes(g.node_name).hex(), "boot": str(g.bootstrap_time),
         "first": str(g.first), "last": str(g.last)} for g in missing_ranges(local, remote)]
data = {"nodes": cases, "now": 1700000300, "wire": wires, "missing": gaps}
if "--write" in sys.argv:
    fixture.write_text(json.dumps(data, indent=2) + "\n")
assert json.loads(fixture.read_text()) == json.loads(json.dumps(data))
got = run([sys.argv[1], str(data["now"])], check=True, capture_output=True, text=True,
          input=wires["local"] + "\n" + wires["remote"] + "\n", timeout=5)
assert json.loads(got.stdout) == {"merged": wires["merged"], "missing": gaps}
print("python-ndn and Rust agree on merged bytes and missing ranges")
