import hashlib
import os
import random
from pathlib import Path

DUMMY_COUNT = 30_000
COMMON_PASSWORDS = [
    "123456",
    "password",
    "qwerty",
    "admin123",
    "rahasia123",
    "mahasiswa123",
]

SHARD_RANGES = (
    ("shard_0_5.txt", set("012345")),
    ("shard_6_A.txt", set("6789A")),
    ("shard_B_F.txt", set("BCDEF")),
)


def sha1_upper(text: str) -> str:
    """Return uppercase 40-char SHA-1 hex digest for a plaintext password."""
    return hashlib.sha1(text.encode("utf-8")).hexdigest().upper()


def get_shard_filename(hash_hex: str) -> str:
    """Determine target shard filename from the first hex character."""
    first_char = hash_hex[0]
    for filename, chars in SHARD_RANGES:
        if first_char in chars:
            return filename
    raise ValueError(f"Karakter awal hash tidak valid: {first_char}")


def main() -> None:
    base_dir = Path(__file__).resolve().parent
    records: dict[str, int] = {}
    common_summary: list[tuple[str, str, int, str]] = []

    for pw in COMMON_PASSWORDS:
        digest = sha1_upper(pw)
        count = random.randint(1000, 950000)
        records[digest] = count
        common_summary.append((pw, digest, count, get_shard_filename(digest)))

    while len(records) < DUMMY_COUNT + len(COMMON_PASSWORDS):
        dummy_hash = os.urandom(20).hex().upper()
        if dummy_hash not in records:
            records[dummy_hash] = random.randint(1, 50000)

    buckets: dict[str, list[str]] = {name: [] for name, _ in SHARD_RANGES}
    for digest, count in records.items():
        buckets[get_shard_filename(digest)].append(f"{digest}:{count}")

    print("Ringkasan Range-Based Sharding:")
    total = 0
    for filename, _ in SHARD_RANGES:
        lines = sorted(buckets[filename])
        out_path = base_dir / filename
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        total += len(lines)
        print(f"  - {filename}: {len(lines):,} record")

    print(f"Total record tersimpan: {total:,}")
    print("\nPassword umum untuk pengujian:")
    for pw, digest, count, shard_file in common_summary:
        print(f"  - {pw:<14} | prefix={digest[:5]} | shard={shard_file} | count={count:,}")


if __name__ == "__main__":
    main()
