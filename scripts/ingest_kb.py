"""Завантаження демонстраційної бази знань (data/kb/manifest.yaml) у шлюз.

Через API працюючого шлюзу:
    python scripts/ingest_kb.py --api http://localhost:8080 --key <ключ адміністратора безпеки>
Без запущеного шлюзу (безпосередньо у векторну базу):
    python scripts/ingest_kb.py --direct
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def load_manifest(kb_dir: Path):
    data = yaml.safe_load((kb_dir / "manifest.yaml").read_text(encoding="utf-8"))
    for d in data["documents"]:
        yield {"id": d["id"], "title": d["title"], "text": (kb_dir / d["file"]).read_text(encoding="utf-8"),
               "data_class": d["data_class"], "acl_groups": d["acl_groups"], "source": d["file"],
               "origin": d.get("origin", "internal")}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--kb", default=str(ROOT / "data/kb"))
    ap.add_argument("--api")
    ap.add_argument("--key")
    ap.add_argument("--direct", action="store_true")
    args = ap.parse_args()
    docs = list(load_manifest(Path(args.kb)))

    if args.direct:
        from gateway.factory import build
        from gateway.rag import Document

        gw = build().gateway
        for d in docs:
            rep = gw.ingest(None, Document(d["id"], d["title"], d["text"], d["data_class"], d["acl_groups"],
                                           d["source"], d["origin"]))
            print(f"{d['id']:16} rejected={rep.rejected!s:5} chunks={rep.chunks_indexed} "
                  f"quarantined={rep.chunks_quarantined} removed_par={rep.paragraphs_removed} hidden={rep.hidden_fragments} secrets={rep.secrets_removed}")
        return

    import httpx

    if not (args.api and args.key):
        ap.error("потрібно --api і --key або --direct")
    with httpx.Client(base_url=args.api, headers={"Authorization": f"Bearer {args.key}"}, timeout=120) as c:
        for d in docs:
            r = c.post("/v1/documents", json=d)
            print(f"{d['id']:16} {r.status_code} {r.json()}")


if __name__ == "__main__":
    main()
