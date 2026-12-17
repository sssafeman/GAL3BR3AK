# Read an exported Zeek connection log

`zeek_conn` reads a local JSON Lines export. The built-in adapter has version
`1.0.0` and risk label `read`. It uses the Python standard library. It never
starts Zeek, captures traffic, looks up names or connects to either endpoint.

## Try the synthetic fixture

Run this example from the repository root. It creates a temporary case and
checks the chain after one call.

```sh
uv run python - <<'PY'
from pathlib import Path
from tempfile import TemporaryDirectory

from g4l3br34k.core.casefile import CaseFile
from g4l3br34k.core.policy import AutonomyController, Scope
from g4l3br34k.core.tools import CallStatus, ToolRegistry
from g4l3br34k.tools.network import register_network_tools

with TemporaryDirectory() as folder:
    case = CaseFile.create(Path(folder) / "case.jsonl", "network")
    registry = ToolRegistry(case_file=case, controller=AutonomyController(), scope=Scope.of())
    register_network_tools(registry, Path("tests/fixtures/network/zeek-conn.jsonl"))
    outcome = registry.call("zeek_conn", {"limit": 1})
    if outcome.status is not CallStatus.OK:
        raise RuntimeError(outcome.reason)
    assert case.verify(expected_head=outcome.entry_hash) == 3
    print(dict(outcome.data))
PY
```

## Export format

Trusted setup selects one regular file in a trusted local directory. Mount
evidence read-only. The adapter opens the file after policy approval and rejects
a symbolic link at the file name. The caller cannot supply a path or raw JSON.

Use a seven-field projection of Zeek `conn.log`. Each UTF-8 line must contain one
object with exactly these fields. Extra fields, duplicate keys and blank lines
fail the entire call, even after the requested result limit.

| Fields | Accepted values |
| --- | --- |
| `ts` | Nonnegative Unix seconds through year 9999. Use an integer or a fixed-point number with up to six fractional digits. |
| `uid` | 1 to 32 ASCII letters or digits. The adapter keeps this ID out of the response and case file. |
| `id.orig_h`, `id.resp_h` | Two IPv4 addresses or two IPv6 addresses without zone IDs. |
| `id.orig_p`, `id.resp_p` | Integers from 0 to 65535. |
| `proto` | `tcp` or `udp`. |

The export may contain up to 256 KiB, 1000 records and 1024 bytes per record
before the line feed. The final line feed is optional. The only argument,
`limit`, accepts integers from 1 to 1000 and defaults to 100.

## Results

`events` lists connections in file order. Each contains a UTC timestamp, the
two canonical IP addresses, the two ports, the transport and an event reference.
`total_count` counts all validated rows. `truncated` reports whether the response
omits rows. An empty file gives zero events and establishes no coverage.

Each reference uses the first 16 hexadecimal digits of SHA-256 over
`zeek_conn:<one-based line number>:` followed by the line bytes before the line
feed. This distinguishes repeated rows and keeps the raw line out of the case.
The registry records the call separately. The result record holds only the
returned references, the returned count and the total count.
