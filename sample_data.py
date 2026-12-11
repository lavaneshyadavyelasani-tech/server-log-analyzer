"""Generate a realistic synthetic access log for demos and testing."""
import random
from datetime import datetime, timedelta

PAGES = [
    ("/", 22), ("/index.html", 12), ("/login", 9), ("/dashboard", 8),
    ("/admission/apply", 7), ("/results", 7), ("/library/catalog", 5),
    ("/api/students", 5), ("/api/attendance", 4), ("/static/app.js", 6),
    ("/static/style.css", 6), ("/contact", 3), ("/old-page.html", 2),
    ("/admin/backup.sql", 1), ("/wp-login.php", 1),
]
AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5) Safari/605.1.15",
    "Mozilla/5.0 (Linux; Android 13) Chrome/119.0 Mobile",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) Safari/604.1",
]


def _status(path: str, rng: random.Random) -> int:
    if path in ("/old-page.html", "/admin/backup.sql", "/wp-login.php"):
        return rng.choice([404, 404, 403])
    if path.startswith("/api/"):
        return rng.choices([200, 500, 503, 401], [88, 5, 3, 4])[0]
    return rng.choices([200, 304, 404, 500, 301], [80, 9, 5, 2, 4])[0]


def generate_sample_log(lines: int = 3000, seed: int = 42) -> str:
    rng = random.Random(seed)
    start = datetime(2026, 12, 7, 0, 0, 0)
    paths, weights = zip(*PAGES)
    users = [f"10.0.{rng.randint(0, 9)}.{rng.randint(2, 254)}" for _ in range(60)]
    out = []

    def fmt(ts, ip, path, status):
        size = rng.randint(300, 48000) if status != 304 else 0
        method = "POST" if path in ("/login", "/api/attendance") else "GET"
        return (f'{ip} - - [{ts:%d/%b/%Y:%H:%M:%S} +0530] "{method} {path} HTTP/1.1" '
                f'{status} {size} "-" "{rng.choice(AGENTS)}"')

    for _ in range(lines):
        # Heavier traffic during working hours.
        hour = int(rng.triangular(0, 23, 11))
        ts = start + timedelta(hours=hour, minutes=rng.randint(0, 59), seconds=rng.randint(0, 59))
        path = rng.choices(paths, weights)[0]
        out.append((ts, fmt(ts, rng.choice(users), path, _status(path, rng))))

    # Simulated attackers / bots hammering the server.
    for ip, base_hour, count, rate, path in [
        ("203.0.113.45", 14, 400, 200, "/login"),
        ("198.51.100.23", 3, 260, 130, "/wp-login.php"),
        ("192.0.2.77", 17, 140, 70, "/api/students"),
    ]:  # rate = requests per minute
        for i in range(count):
            ts = start + timedelta(hours=base_hour, minutes=i // rate, seconds=(i * 7) % 60)
            status = rng.choice([401, 403, 404]) if "login" in path else _status(path, rng)
            out.append((ts, fmt(ts, ip, path, status)))

    out.sort(key=lambda x: x[0])
    return "\n".join(line for _, line in out) + "\n"
