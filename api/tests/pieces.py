"""Sending a file in pieces, as the web app does (app/routers/uploads.py)."""

from __future__ import annotations


def begin(client, kind: str, data: bytes, filename: str = "file.bin"):
    return client.post("/api/uploads", json={"kind": kind, "filename": filename, "size": len(data)})


def piece(client, upload_id: str, offset: int, data: bytes):
    return client.put(
        f"/api/uploads/{upload_id}",
        params={"offset": offset},
        content=data,
        headers={"content-type": "application/octet-stream"},
    )


def send_in_pieces(
    client, kind: str, data: bytes, filename: str = "file.bin", size: int = 700
) -> str:
    """Send all of ``data``; returns the finished upload's id."""
    r = begin(client, kind, data, filename)
    assert r.status_code == 201, r.text
    upload_id = r.json()["id"]
    for offset in range(0, len(data), size):
        r = piece(client, upload_id, offset, data[offset : offset + size])
        assert r.status_code == 200, r.text
    assert r.json()["received"] == len(data)
    return upload_id
