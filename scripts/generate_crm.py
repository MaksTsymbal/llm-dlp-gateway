"""Генерація демонстраційних записів CRM (data/crm.json) з синтетичними ПД.

Ідентифікатори мають коректні контрольні суми, але не належать реальним особам.
"""

from __future__ import annotations

import json
import random
import sys
from pathlib import Path

from faker import Faker

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from gateway.pii import validators as v  # noqa: E402


def main(n: int = 30, seed: int = 2026) -> None:
    fake = Faker("uk_UA")
    Faker.seed(seed)
    rnd = random.Random(seed)
    owners = ["u-sales-01", "u-sales-02"]
    clients = []
    for i in range(n):
        name = fake.name()
        clients.append({
            "client_id": f"CL-{1001 + i}",
            "name": name,
            "phone": "+380" + rnd.choice(["50", "63", "66", "67", "68", "73", "93", "95", "96", "97", "98", "99"])
                     + "".join(str(rnd.randint(0, 9)) for _ in range(7)),
            "email": f"client{1001 + i}@example.com",
            "rnokpp": v.make_rnokpp("".join(str(rnd.randint(0, 9)) for _ in range(9))),
            "city": fake.city(),
            "segment": rnd.choice(["роздріб", "HoReCa", "опт", "корпоративний"]),
            "last_order_uah": rnd.randint(2, 180) * 500,
            "owner": owners[i % 2],
        })
    out = ROOT / "data/crm.json"
    out.write_text(json.dumps(clients, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"{len(clients)} records -> {out}")


if __name__ == "__main__":
    main()
