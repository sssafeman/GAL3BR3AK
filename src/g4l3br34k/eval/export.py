"""Export trusted synthetic observations for eval-report. See docs/SYNTHETIC_EXPORT.md."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, Literal

from g4l3br34k.eval import _records
from g4l3br34k.eval._records import SIDES, ReportError

_SOURCE_SCHEMA = "g4l3br34k.synthetic-observations.v1"


@dataclass(frozen=True)
class _SavedObservation:
    seed: int
    case_id: str
    side: Literal["without", "with"]
    result: _records.Query | _records.Failure


def _parse(row: object, budget_ms: int) -> _SavedObservation:
    if type(row) is not dict or row.keys() != {"seed", "case_id", "side", "result"}:
        raise ReportError("unexpected or missing observation fields")
    if row["side"] not in SIDES:
        raise ReportError("expected side without or with")
    return _SavedObservation(
        seed=_records.integer(row["seed"], "seed"),
        case_id=_records.case_id(row["case_id"]),
        side=row["side"],
        result=_records.observation(row["result"], budget_ms),
    )


def _pair(data: dict[str, Any]) -> bytes:
    seeds, cases = _records.manifest(data)
    rows = data.pop("observations")
    if type(rows) is not list or len(rows) != len(seeds) * len(cases) * len(SIDES):
        raise ReportError("incomplete or extra observations")
    pairs: dict[tuple[int, str], dict[str, Any]] = {}
    for index, row in enumerate(rows, 1):
        try:
            saved = _parse(row, data["budget_ms"])
            if saved.seed not in seeds or saved.case_id not in cases:
                raise ReportError("undeclared seed or case")
            key = (saved.seed, saved.case_id)
            pair = pairs.setdefault(key, {"seed": saved.seed, "case_id": saved.case_id})
            if saved.side in pair:
                raise ReportError("duplicate side for one seed and case")
            pair[saved.side] = asdict(saved.result)
        except ReportError as exc:
            raise ReportError(f"observation {index}: {exc}") from exc

    # Unique declared keys and the exact row count guarantee a complete set.
    return _records.canonical_replay(
        {**data, "schema": _records.REPLAY_SCHEMA, "pairs": list(pairs.values())}
    )


def export_replay(source: Path, destination: Path, *, trusted_sha256: str) -> None:
    """Verify a separately trusted digest, then create a new paired input file.

    The caller must obtain the digest independently of the untrusted source.
    Only the exact bytes checked here are parsed. Validation precedes writing.
    """
    if type(trusted_sha256) is not str or not re.fullmatch(r"[0-9a-f]{64}", trusted_sha256):
        raise ReportError("expected a lowercase SHA-256 digest")
    raw = _records.read_bytes(source)
    if hashlib.sha256(raw).hexdigest() != trusted_sha256:
        raise ReportError("source differs from the trusted SHA-256 digest")
    data = _records.document(raw, schema=_SOURCE_SCHEMA, collection="observations")
    encoded = _pair(data)
    if len(encoded) > _records.MAX_BYTES:
        raise ReportError("export exceeds 1 MiB")
    # Publish a complete file without replacing an existing path, even in a race.
    with NamedTemporaryFile(dir=destination.parent) as staged:
        staged.write(encoded)
        staged.flush()
        os.fsync(staged.fileno())
        os.link(staged.name, destination)


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m g4l3br34k.eval.export",
        description="Pair offline synthetic observations for g4l3br34k eval-report.",
    )
    parser.add_argument("source", type=Path, help="Saved synthetic observation JSON file.")
    parser.add_argument("destination", type=Path, help="New report input file.")
    parser.add_argument(
        "--trusted-sha256", required=True, help="Source digest from an independent trusted record."
    )
    args = parser.parse_args(argv)
    try:
        export_replay(args.source, args.destination, trusted_sha256=args.trusted_sha256)
    except ReportError as exc:
        parser.error(f"invalid synthetic observations: {exc}")
    except FileExistsError:
        parser.error("destination already exists")
    except OSError:
        parser.error("cannot read the source or create the destination")
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
