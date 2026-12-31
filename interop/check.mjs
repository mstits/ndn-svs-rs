import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { Name } from "@ndn/packet";
import { StateVector } from "@ndn/svs";
import { Decoder, Encoder } from "@ndn/tlv";

const fixture = JSON.parse(readFileSync(new URL("restart.json", import.meta.url)));
function encode(vector) {
  const encoder = new Encoder();
  vector.encodeTo(encoder, 3);
  return Buffer.from(encoder.output).toString("hex");
}
function make(key) {
  const vector = new StateVector();
  for (const [name, boot, seq] of fixture.nodes[key]) {
    vector.set({ name: new Name(name), boot }, seq);
  }
  assert.equal(encode(vector), fixture.wire[key]);
  return vector;
}
const local = make("local");
const remote = make("remote");
const input = [encode(local), encode(remote)].join("\n");
const got = JSON.parse(execFileSync(process.argv[2], [String(fixture.now)], { input, timeout: 5000 }));
const gaps = local.listOlderThan(remote).map(({ id, loSeqNum, hiSeqNum }) => ({
  nameTlv: Buffer.from(Encoder.encode(id.name)).toString("hex"),
  boot: String(id.boot), first: String(loSeqNum), last: String(hiSeqNum),
}));
assert.deepEqual(got.missing, gaps);
assert.deepEqual(gaps, fixture.missing);
local.mergeFrom(remote);
assert.equal(encode(local), got.merged);
assert.equal(got.merged, fixture.wire.merged);
assert.equal(encode(Decoder.decode(Buffer.from(got.merged, "hex"), StateVector)), got.merged);
console.log("NDNts and Rust agree on merged bytes and missing ranges");
