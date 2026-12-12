#!/usr/bin/env python3
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "backend"))
from app.core.util import Clock
from app.db.sql_repository import SqlRepository
from app.enrichment.virustotal import VirusTotalClient, to_result

repo = SqlRepository(os.environ["DATABASE_URL"])
repo.init_schema()
vt = VirusTotalClient(os.environ["VIRUSTOTAL_API_KEY"])
for arg in sys.argv[1:]:
    kind, indicator = arg.split(":", 1)
    res = to_result(indicator, kind, vt.lookup(indicator, kind), Clock())
    repo.put_cached_enrichment(res)
    print(kind, indicator, "malicious:", res.malicious, res.label)
    time.sleep(16)
