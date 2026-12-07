import argparse
import re
import sys
import time
from pathlib import Path

from flask import Flask, jsonify, request

PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")


def create_app(shard_path: Path, record_count: int) -> Flask:
    """Create the Flask application for a single shard node."""
    app = Flask(__name__)

    @app.get("/health")
    def health():
        start = time.perf_counter()
        elapsed_ms = (time.perf_counter() - start) * 1000
        return jsonify(
            {
                "status": "ONLINE",
                "shard_file": shard_path.name,
                "record_count": record_count,
                "response_time_ms": round(elapsed_ms, 2),
            }
        )

    @app.get("/search")
    def search():
        prefix = (request.args.get("prefix") or "").strip().upper()
        if not PREFIX_RE.fullmatch(prefix):
            return (
                jsonify(
                    {
                        "error": "Parameter prefix harus 5 karakter heksadesimal (0-9, A-F)."
                    }
                ),
                400,
            )

        start = time.perf_counter()
        matches = []
        with shard_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.startswith(prefix):
                    raw = line.strip()
                    if ":" not in raw:
                        continue
                    full_hash, count_str = raw.split(":", 1)
                    matches.append(
                        {
                            "suffix": full_hash[5:],
                            "count": int(count_str),
                        }
                    )

        elapsed_ms = (time.perf_counter() - start) * 1000
        return jsonify(
            {
                "prefix": prefix,
                "shard_file": shard_path.name,
                "matches": matches,
                "match_count": len(matches),
                "search_time_ms": round(elapsed_ms, 2),
            }
        )

    return app


def count_records(shard_path: Path) -> int:
    """Count valid HASH:COUNT records in the shard file."""
    count = 0
    with shard_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if ":" in line:
                count += 1
    return count


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Shard node Flask server untuk Distributed Password Leak Checker"
    )
    parser.add_argument("--port", type=int, default=5001, help="Port server shard")
    parser.add_argument(
        "--file", required=True, help="Path file shard (contoh: shard_0_5.txt)"
    )
    parser.add_argument("--host", default="0.0.0.0", help="Host bind server")
    args = parser.parse_args()

    shard_path = Path(args.file)
    if not shard_path.is_absolute():
        candidate = Path(__file__).resolve().parent / shard_path
        if candidate.exists():
            shard_path = candidate

    if not shard_path.is_file():
        print(
            f"Error: File shard '{args.file}' tidak ditemukan. "
            "Jalankan 'python generate_data.py' terlebih dahulu.",
            file=sys.stderr,
        )
        sys.exit(1)

    record_count = count_records(shard_path)
    print(
        f"Menjalankan shard node pada {args.host}:{args.port} "
        f"dengan {shard_path.name} ({record_count:,} record)"
    )
    app = create_app(shard_path, record_count)
    app.run(host=args.host, port=args.port, threaded=True, debug=False)


if __name__ == "__main__":
    main()
