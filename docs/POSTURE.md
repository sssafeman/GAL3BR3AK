# Synthetic CBOM inventory

Run the [example](../examples/posture.py) from the repository root.

```sh
uv sync --locked
uv run python examples/posture.py
```

The example reads only the adjacent [synthetic fixture](../examples/posture.cdx.json).
It uses the default `observe` level and writes a fresh case file under `cases/`.
The JSON report includes the case path, verified head hash and inventory.
Keep the head hash separately to check the case later.

## What the reader accepts

Trusted setup passes immutable bytes to `register_posture_tool(registry, cbom)`
from `g4l3br34k.tools.posture`. Call `registry.call("posture_inventory", {})`.
This read-only adapter uses the built-in JSON parser and has version `1.0.0`.
The registry accepts no tool arguments. Callers cannot select files or URLs.

The reader handles a small subset of the
[CycloneDX 1.6 JSON format](https://cyclonedx.org/docs/1.6/json/). Use only
synthetic data. The project requires exactly one `metadata.properties` entry
named `g4l3br34k:synthetic` with the string value `"true"`. This local marker
states the intended use. It cannot prove the source of the data.

The limits are 65,536 UTF-8 bytes and 100 top-level components. Oversized input
fails without truncation. Invalid JSON, duplicate keys, non-finite numbers,
unsupported document formats and missing or conflicting markers produce no
inventory. Check the call status before reading the result.

## How to read the result

Each item refers to a zero-based index in `components`. The document hash
`cbom_sha256` identifies the exact bytes. The result and case record contain
only this hash, counts, indices, recognised labels and fixed status and reason
codes. Descriptions, original references and unknown names stay out.

The reader looks for `type` equal to `cryptographic-asset` and
`cryptoProperties.assetType` equal to `algorithm`. These are the two exact
combinations it recognises in this example. Both detail fields come from
`cryptoProperties.algorithmProperties`.

| Component name | Primitive | Parameter set identifier |
| --- | --- | --- |
| `ML-KEM-768` | `kem` | `"768"` |
| `ML-DSA-65` | `signature` | `"65"` |

`observed` means the listed fields match and the component has a nonblank,
unique `bom-ref` in this list. Missing fields, duplicate references, nested
components, unsupported assets, unknown algorithms and mismatched details
produce `needs_review`. Each item reports the first reason. A single such item
flags the inventory. An absent or empty component list also needs review, even
though the number of flagged items is zero.

These checks describe the supplied declarations only. The reader does no
scanning, cryptographic operations on assets, migration or compliance assessment.
It cannot establish which algorithms a system uses or its post-quantum readiness.
