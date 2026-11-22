"""Install an Enterprise license signed with the development vendor key.

    uv run python tools/benchmark/license.py http://127.0.0.1:8088 <admin password>

Run from ``api/`` (it imports the application's own license code). The
instance takes the license only when it was started with
RS_TRUST_DEV_VENDOR_KEY=true: the benchmark's own stack, never production.
"""

from __future__ import annotations

import os
import sys
import uuid
from datetime import date, timedelta

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "api"))

import riftscope  # noqa: E402


def main() -> int:
    base, password = sys.argv[1], sys.argv[2]
    admin = riftscope.Api(base, os.environ.get("RS_ADMIN_EMAIL", "admin@riftscope.local"), password)
    ent = admin.get("/api/system/entitlements")
    if ent.get("edition") == "enterprise" and ent.get("state") == "valid":
        return 0
    from app.offline import license as licenses
    from app.offline import signing

    with open(os.path.join(ROOT, "deploy", "dev-keys", "vendor-dev-private.pem"), "rb") as fh:
        signer = signing.LocalSigner.from_pem(fh.read())
    lic = licenses.License(
        license_id=f"RS-BENCHMARK-{uuid.uuid4().hex[:8].upper()}",
        org="RiftScope benchmark",
        target_cap=0,
        modules=[],
        issued_at=(date.today() - timedelta(days=1)).isoformat(),
        expires_at=(date.today() + timedelta(days=30)).isoformat(),
        edition="enterprise",
        term="subscription",
        limits={},
        add_ons=[],
    )
    admin.post(
        "/api/system/license",
        files={"file": ("benchmark.riftlicense", licenses.issue(lic, signer), "application/json")},
    )
    print("an Enterprise license of the development vendor key is installed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
