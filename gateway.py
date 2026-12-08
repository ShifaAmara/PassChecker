import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests
from dotenv import load_dotenv
from flask import Flask, jsonify, render_template, request

load_dotenv()

PREFIX_RE = re.compile(r"^[0-9A-F]{5}$")
MAX_BATCH_SIZE = 5000
SHARD_TIMEOUT = float(os.getenv("SHARD_TIMEOUT", "2.5"))
HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range"
HIBP_USER_AGENT = "PassChecker-Distributed-Demo"
HIBP_TIMEOUT = 3

SHARDS = [
    {
        "id": "shard_1",
        "name": "Shard 0-5",
        "range": "0-5",
        "chars": set("012345"),
        "url": os.getenv("SHARD_1_URL", "http://127.0.0.1:5001").rstrip("/"),
    },
    {
        "id": "shard_2",
        "name": "Shard 6-A",
        "range": "6-A",
        "chars": set("6789A"),
        "url": os.getenv("SHARD_2_URL", "http://127.0.0.1:5002").rstrip("/"),
    },
    {
        "id": "shard_3",
        "name": "Shard B-F",
        "range": "B-F",
        "chars": set("BCDEF"),
        "url": os.getenv("SHARD_3_URL", "http://127.0.0.1:5003").rstrip("/"),
    },
]

app = Flask(__name__)


def resolve_shard(prefix: str) -> dict:
    """Map a 5-char uppercase hex prefix to its responsible shard."""
    first_char = prefix[0]
    for shard in SHARDS:
        if first_char in shard["chars"]:
            return shard
    raise ValueError(f"Karakter awal prefix tidak valid: {first_char}")


def probe_shard_health(shard: dict) -> dict:
    """Probe a single shard /health endpoint and measure round-trip latency."""
    start = time.perf_counter()
    session = requests.Session()
    session.trust_env = False
    try:
        resp = session.get(f"{shard['url']}/health", timeout=SHARD_TIMEOUT)
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        if resp.status_code != 200:
            return {
                "id": shard["id"],
                "name": shard["name"],
                "range": shard["range"],
                "url": shard["url"],
                "status": "OFFLINE",
                "shard_file": None,
                "record_count": None,
                "latency_ms": latency_ms,
                "error": f"HTTP {resp.status_code}",
            }
        data = resp.json()
        return {
            "id": shard["id"],
            "name": shard["name"],
            "range": shard["range"],
            "url": shard["url"],
            "status": data.get("status", "ONLINE"),
            "shard_file": data.get("shard_file"),
            "record_count": data.get("record_count"),
            "latency_ms": latency_ms,
            "error": None,
        }
    except requests.RequestException as exc:
        latency_ms = round((time.perf_counter() - start) * 1000, 2)
        return {
            "id": shard["id"],
            "name": shard["name"],
            "range": shard["range"],
            "url": shard["url"],
            "status": "OFFLINE",
            "shard_file": None,
            "record_count": None,
            "latency_ms": latency_ms,
            "error": str(exc),
        }
    finally:
        session.close()


def query_shard(shard: dict, prefix_list: list[str]) -> dict:
    """Query all prefixes routed to one shard, short-circuiting if node is offline."""
    start = time.perf_counter()
    prefix_results: dict[str, dict] = {}
    session = requests.Session()
    session.trust_env = False
    error_msg = None
    status = "ONLINE"

    try:
        for idx, prefix in enumerate(prefix_list):
            try:
                resp = session.get(
                    f"{shard['url']}/search",
                    params={"prefix": prefix},
                    timeout=SHARD_TIMEOUT,
                )
                if resp.status_code != 200:
                    status = "OFFLINE"
                    error_msg = f"HTTP {resp.status_code} dari {shard['name']}"
                else:
                    payload = resp.json()
                    prefix_results[prefix] = {
                        "prefix": prefix,
                        "shard_id": shard["id"],
                        "shard_name": shard["name"],
                        "shard_range": shard["range"],
                        "status": "ONLINE",
                        "matches": payload.get("matches", []),
                        "search_time_ms": payload.get("search_time_ms"),
                        "source": f"Shard Lokal AWS ({shard['name']})",
                        "fallback_used": False,
                        "error": None,
                    }
                    continue
            except requests.RequestException as exc:
                status = "OFFLINE"
                error_msg = f"Node {shard['name']} tidak merespons: {exc}"

            for remaining in prefix_list[idx:]:
                prefix_results[remaining] = {
                    "prefix": remaining,
                    "shard_id": shard["id"],
                    "shard_name": shard["name"],
                    "shard_range": shard["range"],
                    "status": "OFFLINE",
                    "matches": [],
                    "search_time_ms": None,
                    "error": error_msg,
                }
            break
    finally:
        session.close()

    duration_ms = round((time.perf_counter() - start) * 1000, 2)
    return {
        "shard_id": shard["id"],
        "name": shard["name"],
        "range": shard["range"],
        "url": shard["url"],
        "status": status,
        "prefix_count": len(prefix_list),
        "duration_ms": duration_ms,
        "error": error_msg,
        "prefix_results": prefix_results,
    }


def query_hibp_range(prefix: str) -> tuple[list[dict] | None, float, str | None]:
    """Query Have I Been Pwned k-Anonymity range API for a 5-char hex prefix."""
    start = time.perf_counter()
    try:
        resp = requests.get(
            f"{HIBP_RANGE_URL}/{prefix}",
            headers={"User-Agent": HIBP_USER_AGENT},
            timeout=HIBP_TIMEOUT,
        )
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        if resp.status_code != 200:
            return None, elapsed_ms, f"HIBP HTTP {resp.status_code}"

        matches: list[dict] = []
        for raw_line in resp.text.splitlines():
            line = raw_line.strip()
            if ":" not in line:
                continue
            suffix, count_str = line.split(":", 1)
            suffix = suffix.strip().upper()
            count_str = count_str.strip()
            if len(suffix) == 35 and count_str.isdigit():
                matches.append({"suffix": suffix, "count": int(count_str)})
        return matches, elapsed_ms, None
    except requests.RequestException as exc:
        elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
        return None, elapsed_ms, str(exc)


@app.get("/")
def index():
    return render_template("index.html", active_page="single")


@app.get("/batch")
def batch_page():
    return render_template("batch.html", active_page="batch")


@app.get("/cluster")
def cluster_page():
    return render_template("cluster.html", active_page="cluster")


@app.get("/api/cluster-status")
def cluster_status():
    with ThreadPoolExecutor(max_workers=len(SHARDS)) as executor:
        results = list(executor.map(probe_shard_health, SHARDS))

    online_count = sum(1 for item in results if item["status"] == "ONLINE")
    is_local = all(
        ("127.0.0.1" in s["url"] or "localhost" in s["url"]) for s in SHARDS
    )
    return jsonify(
        {
            "shards": results,
            "online_count": online_count,
            "total_shards": len(SHARDS),
            "timeout_seconds": SHARD_TIMEOUT,
            "deployment_mode": (
                "Lokal (127.0.0.1)" if is_local else "Terdistribusi / AWS EC2"
            ),
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
    )


@app.post("/api/check-batch")
def check_batch():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "Body JSON tidak valid."}), 400

    raw_prefixes = body.get("prefixes")
    if not isinstance(raw_prefixes, list) or len(raw_prefixes) == 0:
        return (
            jsonify({"error": "Field 'prefixes' harus berupa list non-kosong."}),
            400,
        )
    if len(raw_prefixes) > MAX_BATCH_SIZE:
        return (
            jsonify(
                {
                    "error": f"Maksimal {MAX_BATCH_SIZE} prefix per batch request."
                }
            ),
            400,
        )

    normalized: list[str] = []
    for item in raw_prefixes:
        if not isinstance(item, str):
            return jsonify({"error": "Setiap prefix harus berupa string."}), 400
        cleaned = item.strip().upper()
        if not PREFIX_RE.fullmatch(cleaned):
            return (
                jsonify(
                    {
                        "error": (
                            "Pelanggaran k-Anonymity ditolak: setiap item harus tepat "
                            "5 karakter heksadesimal (0-9, A-F), bukan hash penuh atau plaintext."
                        )
                    }
                ),
                400,
            )
        normalized.append(cleaned)

    unique_prefixes = list(dict.fromkeys(normalized))
    grouped: dict[str, list[str]] = {shard["id"]: [] for shard in SHARDS}
    for prefix in unique_prefixes:
        target = resolve_shard(prefix)
        grouped[target["id"]].append(prefix)

    active_shards = [shard for shard in SHARDS if grouped[shard["id"]]]

    parallel_start = time.perf_counter()
    shard_outcomes: dict[str, dict] = {}
    with ThreadPoolExecutor(max_workers=max(1, len(active_shards))) as executor:
        futures = {
            shard["id"]: executor.submit(query_shard, shard, grouped[shard["id"]])
            for shard in active_shards
        }
        for shard_id, future in futures.items():
            shard_outcomes[shard_id] = future.result()
    parallel_time_ms = round((time.perf_counter() - parallel_start) * 1000, 2)

    compare_sequential = body.get("compare_sequential", True)
    sequential_time_ms = None
    speedup = None
    degraded = any(
        outcome["status"] != "ONLINE" for outcome in shard_outcomes.values()
    )

    if compare_sequential:
        online_active_shards = [
            shard
            for shard in active_shards
            if shard_outcomes[shard["id"]]["status"] == "ONLINE"
        ]
        if online_active_shards:
            seq_start = time.perf_counter()
            for shard in online_active_shards:
                query_shard(shard, grouped[shard["id"]])
            sequential_time_ms = round((time.perf_counter() - seq_start) * 1000, 2)
            if not degraded and parallel_time_ms > 0 and sequential_time_ms > 0:
                speedup = round(sequential_time_ms / parallel_time_ms, 2)

    results: dict[str, dict] = {}
    shard_summary: list[dict] = []
    for shard in SHARDS:
        sid = shard["id"]
        if sid in shard_outcomes:
            outcome = shard_outcomes[sid]
            results.update(outcome["prefix_results"])
            shard_summary.append(
                {
                    "id": sid,
                    "name": shard["name"],
                    "range": shard["range"],
                    "url": shard["url"],
                    "status": outcome["status"],
                    "prefix_count": outcome["prefix_count"],
                    "duration_ms": outcome["duration_ms"],
                    "error": outcome["error"],
                }
            )
        else:
            shard_summary.append(
                {
                    "id": sid,
                    "name": shard["name"],
                    "range": shard["range"],
                    "url": shard["url"],
                    "status": "IDLE",
                    "prefix_count": 0,
                    "duration_ms": 0.0,
                    "error": None,
                }
            )

    allow_hibp_fallback = bool(body.get("allow_hibp_fallback", False))
    force_hibp = bool(body.get("force_hibp", False))
    hibp_time_ms = None

    if allow_hibp_fallback and not compare_sequential and len(unique_prefixes) == 1:
        single_prefix = unique_prefixes[0]
        entry = results.get(single_prefix)
        if entry and entry.get("status") == "ONLINE" and (
            len(entry.get("matches", [])) == 0 or force_hibp
        ):
            hibp_matches, hibp_ms, hibp_err = query_hibp_range(single_prefix)
            hibp_time_ms = hibp_ms
            if hibp_matches is not None:
                entry["matches"] = hibp_matches
                entry["source"] = "Global API (Have I Been Pwned)"
                entry["fallback_used"] = True
                entry["hibp_time_ms"] = hibp_ms
            else:
                entry["source"] = f"Shard Lokal AWS ({entry['shard_name']})"
                entry["hibp_error"] = hibp_err

    total_time_ms = (
        round(parallel_time_ms + hibp_time_ms, 2)
        if hibp_time_ms is not None
        else parallel_time_ms
    )

    return jsonify(
        {
            "results": results,
            "shard_summary": shard_summary,
            "metrics": {
                "parallel_time_ms": parallel_time_ms,
                "hibp_time_ms": hibp_time_ms,
                "total_time_ms": total_time_ms,
                "sequential_time_ms": sequential_time_ms,
                "speedup": speedup,
                "degraded": degraded,
                "total_received": len(normalized),
                "unique_prefixes": len(unique_prefixes),
                "active_shards": len(active_shards),
            },
            "privacy_log": {
                "endpoint": "POST /api/check-batch",
                "received_count": len(normalized),
                "unique_count": len(unique_prefixes),
                "max_length_received": 5,
                "plaintext_received": False,
                "full_hash_received": False,
                "prefixes_sample": unique_prefixes[:12],
            },
        }
    )


if __name__ == "__main__":
    port = int(os.getenv("GATEWAY_PORT", "5000"))
    print(f"Menjalankan Gateway Server pada 0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, threaded=True, debug=False)
