"""About this installation: its version, its build and which engines can run
here, for everyone signed in. It is what a person quotes when asking for
help, so it says only whether each engine is there, never how it is set up."""

import os

from fastapi import APIRouter

from app import APP_VERSION
from app.deps import CurrentUser, DbSession
from app.schemas import AboutEngineOut, AboutOut

router = APIRouter(prefix="/system", tags=["system"])


@router.get("/about", response_model=AboutOut)
def about(_: CurrentUser, db: DbSession) -> AboutOut:
    from app.apk import decompile, mobsf
    from app.enums import ScanEngine
    from app.oast import tokens as oast_tokens
    from app.scanning import engines, nuclei, render

    tools = decompile.tools()
    nuclei_ready = (
        engines.ENGINES[ScanEngine.NUCLEI].is_available()
        and nuclei.resolve_templates_dir(db) is not None
    )
    found = [
        ("baseline", "Built-in checks", True),
        ("nuclei", "Nuclei", nuclei_ready),
        ("zap", "ZAP", engines.zap_available()),
        ("render", "Browser rendering", render.available()),
        ("out_of_band", "Out-of-band callbacks", bool(oast_tokens.public_url())),
        ("jadx", "jadx", tools["jadx"].available),
        ("apktool", "apktool", tools["apktool"].available),
        ("mobsf", "MobSF", mobsf.configured()),
    ]
    return AboutOut(
        version=APP_VERSION,
        # Set by whoever builds the image (a commit, a tag, a date).
        build=os.environ.get("RS_BUILD", "").strip()[:80],
        engines=[AboutEngineOut(key=k, name=n, available=bool(a)) for k, n, a in found],
    )
