# Rust NDN packets, validation and SVS v3

The core builds exact Interests, signs and verifies NDN Data, constructs SVS publication names and reconciles [SVS v3](https://github.com/named-data/StateVectorSync/blob/8f0b1c5332ff7e7c56b8c5edc247e5f42b671b11/Specification.md) vectors. Its PyO3 and Node-API modules expose the same Rust functions to two [live agents](https://github.com/mstits/ndn-agent-lab). The optional Unix client and responder support the [Rust MCP server](https://github.com/mstits/ndn-mcp-rs) and [Rust repository](https://github.com/mstits/ndn-repo-rs).

The library implements the vector portion of the [C++ version vector](https://github.com/named-data/ndn-svs/blob/f03c991568be6e0d373b61b5f83c7521e6a13476/ndn-svs/version-vector.cpp) and [merge operation](https://github.com/named-data/ndn-svs/blob/f03c991568be6e0d373b61b5f83c7521e6a13476/ndn-svs/core.cpp). It is written from the protocol description and uses [Quarmire's Rust TLV reader and writer](https://github.com/Quarmire/ndn-rs/tree/00b46023f1c380904c43bc1d2be5a43f523dcfcb/crates/core/ndn-tlv). No C++ library is needed.

For a working example, start with the [agent lab installer](https://github.com/mstits/ndn-agent-lab#try-it-in-one-command). The [memory API](#agent-memory-and-exchange), [federated index guide](#federated-search) and [security model](SECURITY.md) explain the contracts for a client or a new binding.

## Run

Tested with Rust 1.95. The first build needs Git and network access for dependencies.

```sh
cargo build --locked
cargo test --locked
cargo run --locked --example compare
printf 'c900\nc90fca0d0703080161d206d40102d60105\n' | target/debug/svs-v3-lab 100
```

The final command compares an empty vector with a peer advertising publications 1 through 5 under `/a` at bootstrap time 2. The argument is the receiver's current Unix time in seconds. Standard input is two newline-separated, hex-encoded StateVector TLVs, local first. Output is JSON. `merged` is a hex TLV. Each item in `missing` carries the complete encoded Name in `nameTlv`, and decimal strings for `boot`, `first` and `last` to preserve 64-bit values across runtimes. Endpoints are inclusive.

The library exposes `Vector::decode`, `reconcile` and `encode`. It accepts arbitrary input order, combines repeated pairs by maximum and keeps empty nodes. It emits [canonical Name order](https://docs.named-data.net/NDN-packet-spec/current/name.html#canonical-order) and sorts epochs numerically. Zero sequence numbers, extra fields, truncated encodings and bootstrap times more than 24 hours ahead are rejected. The 8,800-byte input and merged vector ceiling is a local resource bound. Large gaps remain ranges.

## Live synchronization and signed objects

The [Sync engine](src/sync.rs) tracks progress by producer and epoch. Call `publish` to schedule new local progress immediately, `observe` with authenticated vectors and `poll` when the monotonic timer is due. Use `wait_ms` to schedule the next poll. A poll returns an encoded vector when the host should transmit. The default Rust period is 30 seconds with 10% jitter. The lab uses 1.25 seconds to exercise loss recovery. Older advertisements trigger suppression and aggregation before repair. The runtime handles the outer Interest, its parameter digest and the signed inner Data. Track delivered publications separately from announced progress.

The [lab discovery schema](src/discovery.rs) binds an ephemeral Ed25519 pin to one role under a run authority. The key hash selects the producer prefix. A grant expires after 120 seconds. The reviewer can publish samples, Sync and a decision. The analyst can publish a report, Sync and a receipt. The caller provides the trusted authority pin, expected run, role, action and time. A grant authorizes the peer key. Consumers still verify each packet against that key and the expected name.

The packet API encodes typed SegmentNameComponents and signs FinalBlockId inside MetaInfo. Use a trusted manifest to choose the expected final index, byte count and object digest. Each segment must pass verification before reassembly. The host limits requests and checks the reassembled bytes.

## Agent memory and exchange

[The ndn-agent crate](crates/agent/src/lib.rs) implements a local profile, signed memory, discovery, controlled sharing and delegated computations. It includes a Rust binary. The [lab](https://github.com/mstits/ndn-agent-lab#try-it-in-one-command) provides a one-command local demonstration, native Python and Node clients and a Mac-to-Linux test.

```sh
cargo build --locked -p ndn-agent
dir="$(mktemp -d)/reviewer"
target/debug/ndn-agent init "$dir" reviewer /example/fleet
printf '%s' 'Check relay Delta' | target/debug/ndn-agent remember "$dir" 'Shift log'
target/debug/ndn-agent recall "$dir" relay
```

```rust
use ndn_agent::Agent;
use std::path::Path;

fn lookup(dir: &Path) -> ndn_agent::Result<()> {
    let agent = Agent::open(dir)?;
    for item in agent.recall("relay")?.memories {
        println!("{} {}", item.uri, item.packet_sha256);
    }
    Ok(())
}
```

**Local memory.** Identical notes under one identity reuse the same content-derived name. A different body creates a new immutable entry. Each read verifies the name, signature and identity. Keyword search prioritizes exact topics and title matches. Results include up to five matches and a count of invalid or untrusted records skipped. Inventory lists all valid active entries. The archive is searchable and directly readable by ID. `forget DIRECTORY ID` removes a local record and any active listing for it. Previously distributed copies persist.

**Automatic context.** Call `Agent::prepare(task)` or `ndn-agent prepare DIRECTORY TASK` before generation. The read-only result includes verified citations, ranking scores, retrieval mode, skipped items and a byte count. The budget is three records and 4,096 bytes of titles and bodies for tasks up to 2,048 bytes. Without a model, preparation uses keyword matching. To enable hybrid ranking, use the [lab installer](https://github.com/mstits/ndn-agent-lab/blob/main/model_assets.py) and run `ndn-agent semantic DIRECTORY MODEL_DIR`. The Rust loader checks three pinned model assets, then uses local Model2Vec vectors alongside keyword hits. Configured profiles fail on a missing or invalid model. Weights are reused within the process. Search recomputes embeddings for active entries and the highest-ranked archive candidates. Neither query nor embeddings leave the process during preparation. Authorization and expiry are checked before ranking. The ranker compares the full sentence and its content words against the note and title. Indexed archives can also supply [stemmed term matches](#term-index-and-upgrades). A weak match needs support from both views and a clear lead over the runner-up. It can abstain or confuse related senses of a word. See the [per-query results](https://github.com/mstits/ndn-agent-lab/blob/main/evidence/retrieval.json).

### Persistent local archive

The [Rust archive](crates/agent/src/index.rs) is for locally authored memories. Enable semantic search first. The lab installer can perform both steps. With the release binary on your path, run these commands.

```sh
ndn-agent init-index "$dir"
printf '%s\n' '{"topic":"Vehicle service","text":"Replace worn automobile tyres at the garage."}' | ndn-agent archive "$dir"
ndn-agent prepare "$dir" "Where can I get new car tires?"
ndn-agent index "$dir"
```

The archive receives newline-delimited JSON on stdin, with one `topic` and one `text` per line. Each transaction commits at most 8,192 records. Retrying the original stream skips duplicates, including notes already in the active vault. After a partial failure, previously committed batches remain. A full active vault routes new local saves to the initialized archive. Imported, listed and privately shared notes stay in the active vault. Archive records are eligible for local search, direct reads and deletion. They cannot be published, delegated or shared from the archive. Empty searches and inventory stay bounded to the active vault.

- SQLite stores each signed Data packet separately. AES-256-GCM protects packets, centroids and vector pages. A local vault key wraps independent random encryption and HMAC-SHA-384 lookup keys. The database exposes sizes, approximate record counts, cluster membership, page activity and equality of keyed title tags. Its contents have no external rollback or completeness guarantee. Preserve the entire profile in a consistent backup while writers are stopped.
- Each vector has 256 signed 8-bit coordinates. Once there are enough samples, the importer learns 128 centroids from an early sample. The first pass includes unclustered records, exact-title candidates and the 12 nearest clusters. Without an exact title or a strong candidate, search scans the other encrypted pages in parallel. Results are approximate. A shifted topic distribution can increase the cost of fallback or lower recall.
- Up to 48 vector, 48 term and 16 exact-title candidates enter the same verification and ranking pass as active notes. An exact title ranks first. Deletion removes the document and clears its vector slot. Disk pages and learned centroids may remain. The [scale fixture](https://github.com/mstits/ndn-agent-lab/blob/main/scale_trial.py) includes forced process boundaries, a duplicate retry, direct citation checks and deletion.

### Term index and upgrades

A rare term can locate a note even if the nearest vector clusters miss it. New archives and contribution indexes track terms from the first insert. Starting at 256 notes, the [term index](crates/agent/src/index/lexical.rs) selects candidates by BM25 and the [ranker](crates/agent/src/semantic.rs) scores the verified text again. Smaller collections, older indexes and queries with no indexed terms use the earlier ranking path.

For a vector-only archive, stop older writers and make a consistent backup. The new reader can use the original format. To enable term retrieval, run the command for each existing index once. The conversion reads and verifies every packet inside a single transaction. Allow extra disk space for the journal and postings. Older binaries cannot reopen a converted index. A failed transaction leaves the previous format readable.

```sh
ndn-agent index-terms "$dir"
ndn-agent index-contribution-terms "$dir"  # only if contributions.sqlite3 exists
```

The tokenizer splits on non-alphanumeric characters, lowercases and stems English alphabetic words. Each stem gets an HMAC-SHA-384 lookup tag. AES-256-GCM protects groups of slot offsets, frequencies and lengths. Tag equality, block ranges, access patterns and approximate frequencies remain visible. Deleting a record updates its postings, vector and packet in one transaction.

For term lookup, the reader skips the same English function words as the semantic ranker. If a query has three or more distinct content stems and only one matches, the reader relies on that single term only when it occurs in roughly 1% of the archive or less. Otherwise it retains semantic ranking. This keeps template-heavy logs from making ordinary words look like strong matches.

The search uses up to 32 distinct terms and 500,000 postings. It drops absent terms and weights below 1.5, using the natural log of `(N + 1) / (df + 0.5)`. BM25 uses k1 1.2, b 0.65 and a fixed reference length of 120 tokens. The combined score adds normalized BM25, full-sentence cosine and 0.6 times an ordered proximity score. Neighboring query terms contribute most when adjacent and stop contributing after eight positions. See the [FiQA results](https://github.com/mstits/ndn-agent-lab#retrieval-beyond-authored-examples) for comparison with SQLite FTS5. Federated search uses each publisher's own statistics locally. The caller compares replies without pooling private term frequencies.

**Trust and discovery.** Initialize each profile separately. Keep the generated name, root, key and private directory. Exchange public pins through a trusted channel. An operator can edit `agent.json` to add the following fields to a reviewer. Both parties must use the same root, with forwarder routes to each serving agent. Reopen Rust handles after a policy edit. The service and language adapters reload on each request.

```json
{
  "socket": "/absolute/path/to/ndnd.sock",
  "peers": {
    "analyst": {
      "public_key": "REPLACE_WITH_ANALYST_PUBLIC_KEY_HEX",
      "catalog": true,
      "delegate": true,
      "auto_topics": ["Harbor latency"]
    }
  }
}
```

On the analyst side, set its own socket, `publish` to true, `capabilities` to `["latency-review", "word-count"]` and add a `reviewer` peer with its own public pin and `accept_jobs` set to true. Start `ndn-agent serve DIRECTORY` and route its prefix through NDNd. [The working example](https://github.com/mstits/ndn-agent-lab/blob/main/agent_trial.py) provisions two isolated forwarders. Directory Interests carry a fresh random challenge. The response must match the exact name, expected public key and time window. Synchronize clocks to within ten seconds. Each side can trust up to twelve peers.

### Autonomous discovery

`ndn-agent find DIRECTORY SKILL` searches approved peers and signed directories. Use `ndn-agent scout DIRECTORY SKILL 15` to refresh every 15 seconds, print the first result and emit subsequent changes as JSON lines. Each cycle reloads the operator policy. Use `word-count` or `latency-review`. Python and Node expose `find(skill)`.

A directory operator sets `advertise` to true on each peer whose alias and public signing pin may be disclosed. A reader independently pins the directory agent and sets `directory` to true on that peer. Interests use fresh challenges under the directory prefix and then the individual service prefixes. The skill filter stays local. Forwarder routes to both prefixes are required. The implementation follows one hop and probes up to 12 additional candidates. A conflicting referral is excluded. Local pins take precedence. A referral never edits peer configuration. The returned `via` and `can_delegate` fields distinguish a referral from operator-approved delegation. Signed statements can still contain inaccurate capability claims.

**Free exchange.** The operator runs `ndn-agent publish DIRECTORY ID SECONDS` to list one local item for up to 24 hours and `withdraw DIRECTORY ID` to stop listing it. This lab uses a single free attribution policy, `free-attribution-v1`. A reader retains the source author, exact URI and digest with any use. The consumer checks a signed offer and the original Data, then saves both for historical recall. Withdrawal blocks new acquisition through this workflow. Removing the publisher pin excludes prior imports from subsequent reads. Listing names, topic titles and published text can be visible to other network participants. Only share data suitable for that exposure. There is no payment, licensing enforcement or global registry.

**Scoped jobs.** `delegate DIRECTORY WORKER SKILL ID JOB` signs a 120-second grant binding the worker, operation, previously acquired memory and packet digest. The Interest carries this grant in its application parameters. The worker independently validates the signer, grant, active listing and capability. It can count words or classify three synthetic latency readings in milliseconds against a 100 ms threshold. It records the signed response before answering. Identical retries reuse that response. Never reuse a job label for another request. The operations cannot run scripts, spend money or act on private notes.

**Local work history.** `ndn-agent reputation DIRECTORY WORKER` revalidates the signed source, listing, grant and response against current pins and checks the answer independently. Counts are grouped by skill and distinct input text. Repeating a job or renaming the same input adds no credit. A signed, correctly scoped disagreement is recorded as a dispute and returned as an error. A dispute takes precedence for the same input. Missing evidence becomes ignored. Invalid signatures and network failures add no rating. This is evidence for two deterministic operations only. It grants no permission and makes no claims about other agents or capabilities. An operator can export signed material for one job with `proof DIRECTORY JOB`. The export includes the published input and listing.

### Hardware identity and portable work evidence

On a supported Mac, run `ndn-agent device-init DIRECTORY` and distribute the resulting P-256 public pin through a trusted channel. Repeating enrollment signs a fresh possession challenge with the existing reference. Set `device` on the corresponding issuer peer at workers and independent verifiers. Each new grant binds both agents' Ed25519 pins, root, operation, input, job and time window in a second signature using [Apple Secure Enclave](https://developer.apple.com/documentation/cryptokit/secureenclave/p256/signing/privatekey). Rust verifies the signature on both macOS and Linux. The small [Swift bridge](crates/agent/src/Device.swift) requires Apple developer tools.

This is a device co-signature for job grants. Ed25519 packet keys stay in software. The optional hardware vault uses a separate wrapping key. The public signature demonstrates possession of the pinned key. A remote verifier needs a trusted enrollment process to know its hardware origin. Keep the owner-only device reference on the original Mac. Any process with access to that profile and the device may request signatures. There is no per-job biometric confirmation. If an issuer pin is configured, missing or invalid co-signatures fail. Coordinate enrollment across workers and reviewers before restarting work. Older unsigned grant evidence will no longer satisfy a new device requirement.

```sh
ndn-agent export-review "$reviewer" sample-1 600 > review.json
ndn-agent import-review "$auditor" < review.json
ndn-agent reputation "$auditor" analyst
```

An operator transfers the review file separately. It contains the original listed input, receipt, grant, signed result and a signed digest binding the bundle and expiry. The receiver pins both identities in the same root, enables `reviews` for the reviewer and `catalog` for the worker. Delegation permission is unnecessary. The [verifier](crates/agent/src/exchange/portable.rs) checks the signatures and recomputes the job. This proves a particular bounded computation. Review selection, clock accuracy and underlying observations still require judgment.

Local counts and `portable` counts remain separate. Distinct input text counts once per skill across reviewers, with disputes taking precedence. Import rejects altered evidence, conflicting active reviewer/job pairs and invalid time windows. Counts are checked again against current permissions on each read. The store allows 128 active reviews, up to 128 KiB per bundle, with lifetimes up to 30 days.

**Encrypted sharing.** Configure a shared root, pinned signing identities and a route to the sender as above. Catalog and publication rights are unnecessary. For an analyst sending to a reviewer, use these steps.

1. Run `ndn-agent recipient REVIEWER_DIR`. Transfer the public string over an authenticated channel. Set it as `peers.reviewer.recipient` on the analyst and set `peers.analyst.receive` to true on the reviewer. Never transfer the vault identity file.
2. On the analyst run `ndn-agent share ANALYST_DIR ID reviewer 600` for an unlisted, locally authored note. Send the returned opaque handle separately. The analyst must be serving its prefix.
3. On the reviewer run `ndn-agent receive REVIEWER_DIR analyst HANDLE`. The receiver checks the outer Data signature, decrypts the recipient-bound envelope and verifies the inner signed memory. The signed ciphertext uses `ROOT/analyst/sealed/HANDLE`. The network can observe the sender prefix, opaque handle, size and timing. The title, original ID and text remain inside the encrypted envelope.
4. Run `ndn-agent unshare ANALYST_DIR HANDLE` to stop serving it. Previously cached packets and recipient copies may persist. The profile checks expiry and sender access on subsequent reads. A recipient who saved the plaintext can retain it. Authorized local clients, including MCP, see decrypted data. Imported private notes are ineligible for relisting, forwarding through share or delegation.

### Pin live peer authentication

A profile can require ML-DSA-87 in addition to the Ed25519 Data signature. This is an experimental NDN application protocol. It needs bilateral enrollment. The [public MIT review package](https://github.com/mstits/ndn-agent-security-review) includes runnable tests, the transcript format and review scope.

1. Create each offline profile first. To use a Secure Enclave signing root, select hardware vault protection **before** the first enrollment. The default vault uses a software root. Rewrapping an existing vault preserves an existing root.
2. Run `ndn-agent auth-init DIRECTORY` at each end. Record the public `root_pin`, the Ed25519 `public_key` from the profile and the recipient returned by `ndn-agent recipient DIRECTORY` for encrypted operations. Verify these independently with the other operator.
3. Put the other party's entire public `root_pin` in its existing `peers[alias].ml_dsa_root` entry in `agent.json`. Keep the expected `public_key`, any `recipient` and the minimum operation permissions. Make the reciprocal change at the other end. Never exchange the profile directory. Enrollment alone grants no operations.
4. Run `ndn-agent auth-status DIRECTORY`. Compare the signing root and generation. Start the service and check both peers with an authorized read. Treat a missing proof or an unavailable peer as incomplete delivery.

The default leaf lifetime is one day. An optional first-enrollment parameter in seconds ranges from 5 to 2,592,000. On the first signing operation or status check at or after expiry, the profile issues a new leaf. `ndn-agent auth-rotate DIRECTORY` forces an early renewal. The root pin remains stable. Peers remember the highest accepted generation across process restarts. A forced rotation takes effect at another peer when it accepts the new certificate. Rotate roots or remove permissions through a coordinated policy update.

For pinned outbound calls the agent exchanges certificates, sends the signed inner Interest and retrieves a detached proof before returning the response. Search and job handlers enforce the pinned caller's identity. Public Data remains readable by ordinary clients. Unpinned peers use the legacy path. Neither ordinary Data nor portable work history acquires a durable ML-DSA signature from a live exchange. See the [security model](SECURITY.md) before deployment.

### Federated search

Each owner builds an independent index of records explicitly contributed to approved readers. A requester sends an encrypted query to each configured peer in parallel, verifies the returned signed packets, then ranks the results with local evidence. No central vector service or database copy is involved. This is query-time federation. Disconnected peers require a new query after reconnection.

1. Initialize separate profiles with the same namespace and distinct names and keys. Both need a local forwarder socket, routes and a configured semantic model for indexed retrieval. Exchange each agent's `public_key` and the output of `ndn-agent recipient DIRECTORY` privately over an authenticated channel.
2. Under `peers.analyst` on the reader, set the analyst's `public_key`, `recipient` and `"search": true`. On the analyst, set the reader's `public_key`, `recipient` and `"serve_index": true` under `peers.reviewer`. Neither permission implies the other. Publication and delegation grants are unnecessary.
3. On the analyst, write approved source records as JSON lines. Inspect results locally and start the publisher.

```sh
printf '%s\n' '{"topic":"Vehicle service","text":"Replace worn automobile tyres at the garage."}' | ndn-agent contribute "$analyst"
ndn-agent contributions "$analyst" "Vehicle service"
ndn-agent serve "$analyst"
```

4. With consent to disclose the question to every search peer, run `ndn-agent federated "$reviewer" "Where can I get new car tires?"`. Cite `context.evidence[].uri` and `packet_sha256`. A remote-only hit carries `terms: "federated-read"` and stays out of the local vault. Remove an entry on the owner with `ndn-agent uncontribute "$analyst" ID`.

The [search handler](crates/agent/src/federation.rs) reads only `contributions.sqlite3`. The private archive and active vault stay outside this request path. Every reader authorized on the same profile can search the whole contributions corpus. Use separate profiles for different audiences. The signed Interest parameters contain a fresh challenge and an encrypted single-line query of up to 1,024 bytes. Peers need clocks within ten seconds. Each reply carries up to three signed notes. Large packets may be omitted to fit the wire limit. `responded` lists verified replies, `unavailable` includes timeouts and rejected replies, and `truncated` identifies replies shortened for packet size. Empty evidence is valid. Read the [security notes](SECURITY.md) before connecting real peers.

### Vault protection and migration

Fresh profiles use `state.aes` and `vault.key`. Run `ndn-agent init-hardware DIRECTORY NAME ROOT` to create a device-bound profile on a compatible Mac. For an existing v2 profile use `ndn-agent vault-lock DIRECTORY`. It verifies the existing keys, authenticates the state and index headers and tests a round trip before replacing the key file. Repeating it checks the existing key. `ndn-agent vault-status DIRECTORY` reports software or Secure Enclave storage. A lost Mac can mean a lost vault. See the [security model](SECURITY.md) for the limits of hardware protection and the scope of the post-quantum algorithms.

For a previous `state.age` profile, stop writers and keep the source directory. Retire active private transfers and remove old recipient pins with the previous version first. Use `ndn-agent upgrade OLD NEW` or `ndn-agent upgrade-hardware OLD NEW` with a new destination. The [read-only importer](crates/agent/src/legacy.rs) checks signatures, preserves the NDN signing seed, authenticates old packets and rebuilds the local index. Allow room for both copies. A failed import can leave an incomplete destination. Retry into a fresh directory. Validate counts and citations before switching clients. Do not run both copies as active publishers. Redistribute the new ML-KEM-1024 recipient pin separately. The older plaintext `state.json` format still uses `ndn-agent protect DIRECTORY`.

The active vault uses file locking, file sync and atomic replacement. It supports 256 memories, 12 concurrent offers, 64 pending transfers lasting at most 24 hours, 256 outgoing job labels and 512 results within a 16 MiB clear state limit. Packets remain subject to the 8,800-byte wire limit. There is no external rollback protection, automated key rotation or credential distribution for this profile. The rotating certificate peer below is a separate experiment.

## Continuous native peer

```sh
cargo build --locked --features unix-client --bin ndn-peer
cargo test --locked --workspace --all-features
```

The [Rust peer](src/bin/peer/main.rs) has a producer, consumer and Sync engine on a single private NDNd face. Use [the lab launcher](https://github.com/mstits/ndn-agent-lab#continuous-publishers-and-partitions) to provide a dedicated socket, routes, run membership, enrollment and an independent verifier. The peer requires no Python or JavaScript runtime. Its control pipe handles enrollment, signed membership changes, timing and counters.

The [group module](src/stream.rs) binds typed version 3 Sync Interests to their application parameters. It accepts progress only from the corresponding authenticated publisher. A claimed third-party sequence can echo previously verified announcements. The consumer fetches exact names independently per publisher. A contiguous delivery cursor and a rolling digest advance after verification and a successful spool write. Retries preserve holes until the missing Data arrives.

The [certificate profile](src/certificate.rs) supports [NDN v0.3 certificates](https://docs.named-data.net/NDN-packet-spec/current/certificate.html) with KEY content, Ed25519 SubjectPublicKeyInfo, a named issuer and UTC ValidityPeriod. The authority pin, group epoch and number of sequences per signing generation are provisioned out of band. Certificates use `/<run>/<role>/KEY/<generation>/issuer/v=<generation>`. A retired generation remains usable only to verify its historical range while the certificate is valid. A fresh group name prevents key identifier collisions across runs. Each link also uses fresh TLS identities independently of publisher rotation.

### Recovery and group changes

```text
ndn-peer SOCKET ROOT ROLES ROLE BOOT SPAN PERIOD_MS AUTHORITY_PIN [PRIVATE_STATE_DIRECTORY]
```

With a private state directory, supply 32 random bytes to stdin before the first line of commands. Preserve these bytes per peer in a separate trusted supervisor. Use the same directory, initial role list, role, namespace, epoch, key span and authority on restart. The [journal](src/bin/peer/journal.rs) takes an exclusive lock, derives separate authentication and signing keys, syncs packet records and atomically replaces a checkpoint covering the committed prefix. It verifies that prefix before replay and discards an incomplete tail. Recovery checks the original names, certificates and signatures at commit time, reconstructs the spool and resumes contiguous delivery. The next publication uses a fresh sequence. An expired active certificate prevents resumption.

The directory holds plain signed packets, timestamps, a checkpoint and a replaceable `view.json` index for the local MCP service. Protect it from other users. No private signing seed is written there. Anyone who retains the recovery secret and run configuration can derive past and future generation keys. Replacing the whole directory with a previous valid snapshot requires a separate rollback defense. Storage grows with the run.

The [access policy](src/access.rs) accepts `control HEX_DATA` on the management pipe. The pinned authority signs `ROOT/control/N` with locator `ROOT/KEY/authority`. The JSON body contains exactly `boot`, `revision`, `role`, `action` and `generation`. Start revisions at one and advance by one. The [launcher](https://github.com/mstits/ndn-agent-lab/blob/main/lifecycle.py) shows the wire encoding and acknowledgments.

- A candidate outside the initial comma-separated list waits for `join` with generation zero. Apply the same signed history in order to each peer.
- `revoke` denies a specific positive generation for that publisher. Peers stop admitting its announcements, fetching its data and serving the affected packets. A gap inside a revoked range blocks contiguous progress on that stream. Provision a fresh identity to continue.
- `leave` with generation zero removes the role from future vectors, preserves other cursors and retires that name for the run. The group allows 32 distinct identities over its lifetime.

A change takes effect locally once delivered. The supervisor must deliver missed controls to returning peers before allowing traffic. These are lab-specific signed controls. They do not invalidate independent caches or encrypt prior publications.

## Reproduce the cross-language check

The [duplicate-epoch test](tests/vectors.rs) checks the same canonical bytes and inclusive range as [python-ndn PR 120](https://github.com/named-data/python-ndn/pull/120) when a sequence crosses 2³².

The [fixture](interop/restart.json) covers three producers, a restart, a stale claim and a sequence crossing 255. The independent checks use a sibling agent lab environment, Node 24.24 and the [NDNd source](https://github.com/named-data/ndnd/tree/c269ab623a92e8bee759a8b8e88655d14acd6ba1/std/ndn/svs/v3) with Go 1.27. Run from this directory after building. For Python, prepare the environment in [the agent lab](https://github.com/mstits/ndn-agent-lab) first.

```sh
../ndn-agent-lab/.venv/bin/python interop/check.py target/debug/svs-v3-lab
npm ci --prefix interop --ignore-scripts --no-audit --no-fund
node interop/check.mjs target/debug/svs-v3-lab
here="$PWD"
checkout="$(mktemp -d)"
git clone -q https://github.com/named-data/ndnd.git "$checkout"
git -C "$checkout" checkout -q --detach c269ab623a92e8bee759a8b8e88655d14acd6ba1
(cd "$checkout" && go run "$here/interop/check.go" "$here/interop/restart.json")
```

Python and JavaScript construct their own state and check Rust's merged bytes and missing ranges. The Go check parses and re-encodes the three vectors, and checks the two epochs in the merged state. The C++ implementation was reviewed as source only. Empty nodes and duplicate fields can have different semantics across libraries. The fixture omits those cases, and JavaScript fixtures use safe integers.

The comparison example measures the pinned [neighbor advertisement codec](https://github.com/Quarmire/ndn-rs/blob/00b46023f1c380904c43bc1d2be5a43f523dcfcb/crates/protocols/ndn-svs-core/src/codec.rs) on the group fixture. It recovers one pair on each input. The group implementation preserves 2, 4 and 4 pairs. This result applies to those functions and inputs only.

## Native bindings

Run `../ndn-agent-lab/setup.sh` for the whole lab, or `./build-bindings.sh /absolute/path/to/venv/bin/python` from this directory for just the bindings. The helper builds the Node module in `bindings/node` and installs the Python extension into the supplied virtual environment using uv. It supports macOS and Linux. The [Node declarations](bindings/node/index.d.ts) list argument types.

| Python `import ndn_core` | Node `require("./bindings/node")` | Purpose |
| --- | --- | --- |
| `interest` | `interest` | Exact MustBeFresh Interest with a random nonce and lifetime in ms |
| `public_key` | `publicKey` | Derive a raw 32-byte Ed25519 pin from a 32-byte secret seed |
| `sign_data` | `signData` | Sign a Blob with a named locator and freshness in ms |
| `verify_data` | `verifyData` | Match the expected name, locator and public key before releasing content |
| `publication_name` | `publicationName` | Concatenate the node and group names with typed timestamp and sequence components |
| `reconcile_json` | `reconcileJson` | Calculate merged state and missing intervals from two binary state vectors |
| `segment_name` | `segmentName` | Append a typed segment index |
| `sign_segment` | `signSegment` | Sign a segment with its final index |
| `verify_segment` | `verifySegment` | Require the exact segment, signer and final index |
| `issue` | — | Mint a signed grant in the Python launcher |
| `authorize` | `authorize` | Verify a grant for a specific run, role and action |
| `Sync` | `Sync` | Schedule announcements and repairs with publish, observe and poll |

Names are complete Name TLVs. Use Python bytes or Node Buffers. JavaScript uses bigint for epochs and sequence numbers. The bindings leave async socket management to the hosts. Neither runtime shells out to the vector CLI.

## Protocol boundaries

The [packet module](src/packet.rs) implements a narrow [v0.3 Data](https://docs.named-data.net/NDN-packet-spec/current/data.html) profile with Content, optional Blob type and freshness, and Ed25519 with a Name KeyLocator. Verification covers the original signed bytes. Unknown or unsupported fields are rejected. The `unix-client` feature adds bounded single-packet fetch and exact Interest replies on a local forwarder face. It handles bare Data and a subset of unfragmented NDNLPv2. The [catalog crate](crates/catalog/src/lib.rs) shares operator-selected names, public keys and optional packet digests.

This is a prototype. Authenticate announcements before merging and keep successful delivery state separate from advertised progress. The live peer uses one epoch per run and a pinned issuer. General trust chains, automated cross-site control distribution and browser transports remain outside this profile.

## Contributing

Run `cargo test --locked --workspace --all-features`, `cargo fmt --all --check` and `cargo clippy --locked --workspace --all-features --all-targets -- -D warnings`. For wire changes, include exact input bytes and the expected result from a second implementation. For changes to ranking, report the baseline, byte limit and misses on the same corpus. Use [private reporting](SECURITY.md) for sensitive findings.

## License

The [MIT License](LICENSE) covers the original code and documentation in this repository. Dependencies retain their own licenses.
