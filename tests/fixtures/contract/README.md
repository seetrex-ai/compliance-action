# Reader contract 1 and propose exchange version 2 (copy)

Byte-for-byte copies of the reader contract the proposal step speaks, as the
Seetrex service defines it.

Contract set: `2026-12-a`.

The seven schemas, and the templates of the ten categories the proposal step
can propose (`templates/*.json`).

SHA-256 of the copies:

```
a0d5eac2d19ef3ad479971a7ef7664272ce61dc3e201cae61dcc69c5566d7f3e  facts.schema.json
7f7c4ccd1500bbff7d0ba06c9fd2b078ceb44b470b46afd08b5448544397940d  propose-request.schema.json
c946af8f685f75d39482e9a60d9442e7503b07d7224fcb07e9391cae9f631fcf  propose-response.schema.json
20944e3598cf215bd0852b10c671b3f8df593dc5ce4b93933e9106ff01bdb0aa  propose-request-2.schema.json
fbbfafe862acb7c1e5002afaba8cb7df057a01ff981058f6954a1b6db05d0aaa  propose-response-2.schema.json
ef079dca9d4f8939b26d90a29730636af5fc9810a8ce0c77d343ef9fb9f89a9d  reader-request.schema.json
2a05518f3217cda437b43aba3d37c687bc55c4c6b3de565830e87ea63da64ff8  reader-response.schema.json
```

The proposal step speaks version 2 of the propose exchange
(`propose-request-2.schema.json`, `propose-response-2.schema.json`): version 1
plus `model` in the done answer, which says whether the model was consulted
and whether document text left for the external LLM provider. The version 1
schemas stay here because `derive.jq` reads them, and
`tests/test_contract.sh` checks that the version 2 schemas give the same
runtime contract.

The tests read the contract from here, never from a copy written into a
test: the closed list of documents, the detector catalogue, the shape of the
request and the leaves of each payload.

**What the Action reads at run time** is `bin/contract/reader-contract-1.json`,
derived from these schemas by `derive.jq` (this directory). `tests/test_contract.sh`
derives it again and fails if the file in `bin/` differs, and checks that the
leaves of every payload are exactly the keys of the category's template. When
the contract moves: copy the seven schemas and the templates again, give the
set a new name above, update the hashes, and regenerate:

```
jq -S -n --slurpfile req propose-request.schema.json \
  --slurpfile resp propose-response.schema.json \
  --slurpfile facts facts.schema.json --slurpfile targets detector-targets.json \
  -f derive.jq | tr -d '\r' > ../../../bin/contract/reader-contract-1.json
```

(and change `derived_from` in `derive.jq`).

`detector-targets.json` is not a schema: it is the Seetrex reader's map
detector -> layer-D fields of the same contract set (the hints set no
field), which the schemas do not carry. Its `source` names the set, and so
does `derived_from`; `derive.jq` refuses
it if its ids are not the catalogue, if a target is not a layer-D field of
its category, or if a layer-D field has no detector. Copy it again with the
schemas.
