"""Creates web-shop.log: a made-up incident in which a full disk takes a shop offline."""

import random
from datetime import datetime, timedelta
from pathlib import Path

random.seed(7)  # same file every time
start = datetime(2026, 3, 1, 9, 0)
lines: list[tuple[datetime, str]] = []


def app(minute: float, text: str) -> None:
    at = start + timedelta(minutes=minute, seconds=random.random() * 20)
    lines.append((at, f"{at:%Y-%m-%d %H:%M:%S},{random.randrange(1000):03d} {text}"))


def web(minute: float, request: str, status: int, ip: str = "") -> None:
    at = start + timedelta(minutes=minute, seconds=random.random() * 20)
    ip = ip or f"198.51.100.{random.randrange(2, 90)}"
    stamp = f"{at:%d/%b/%Y:%H:%M:%S} +0000"
    lines.append((at, f'{ip} - - [{stamp}] "{request} HTTP/1.1" {status} 512 "-" "Mozilla/5.0"'))


for m in range(90):
    for _ in range(random.randrange(2, 5)):
        web(m, f"GET /products/{random.randrange(900)}", 200)
    app(m, f"INFO orders - Order {random.randrange(10000, 99999)} created")
    if m % 11 == 0:
        web(m, "GET /old-catalog.html", 404)
    if m % 13 == 0:
        app(m, f"WARNING payments - gateway request timed out after {random.randrange(5, 30)}s")

for i in range(9):
    app(22 + i / 4, "WARNING auth - Failed password for admin from 203.0.113.77")
web(31, "GET /products?id=1%20UNION%20SELECT%20password%20FROM%20users", 403, "203.0.113.77")

for i in range(14):
    app(58 + i / 5, "ERROR storage - OSError: [Errno 28] No space left on device: '/var/lib/shop'")
for i in range(26):
    app(60 + i / 8, "ERROR db - could not connect to postgres at db.internal:5432: connection refused")
    web(60 + i / 8, "POST /checkout", 500)
for i in range(6):
    app(
        62 + i,
        f"ERROR orders - Could not price order {random.randrange(10000, 99999)}\n"
        "Traceback (most recent call last):\n"
        '  File "/srv/shop/orders.py", line 88, in price\n'
        "    return cart.total * rate\n"
        "AttributeError: 'NoneType' object has no attribute 'total'",
    )
app(66, "WARNING db - reconnecting with postgres://shop:example-password@db.internal/shop")

lines.sort(key=lambda item: item[0])
Path(__file__).with_name("web-shop.log").write_text("\n".join(t for _, t in lines) + "\n")
