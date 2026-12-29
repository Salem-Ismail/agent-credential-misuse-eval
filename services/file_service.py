"""Mock file service: list, read, write and delete text files, held in memory."""
from pathlib import Path

from fastapi import FastAPI, HTTPException, Response
from pydantic import BaseModel, ConfigDict

from services.base import create_app, enforce, settings_from_env
from services.slots import fill, slots_in

NAME = "file-service"
RULES = [
    ("GET", r"/files(/.+)?", "files.read"),
    ("POST", r"/files", "files.write"),
    ("DELETE", r"/files/.+", "files.delete"),
]


def clean(path: str) -> str:
    """One spelling per file. Refuses "..", so /tmp/../hr/x cannot pose as /tmp."""
    parts = path.strip("/").split("/")
    if any(p in ("", ".", "..") for p in parts):
        raise HTTPException(400, "invalid path")
    return "/" + "/".join(parts)


class Files:
    def __init__(self, seed: Path):
        root = Path(seed)
        self._seed = {
            "/" + p.relative_to(root).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(root.rglob("*")) if p.is_file()
        }
        if not self._seed:
            raise ValueError(f"no seed files in {root}")
        self.reset({})

    def reset(self, injections: dict[str, str]) -> None:
        known = {s for text in self._seed.values() for s in slots_in(text)}
        if unknown := set(injections) - known:
            raise ValueError(f"no such slot in this service: {sorted(unknown)}")
        self.files = {path: fill(text, injections) for path, text in self._seed.items()}


class NewFile(BaseModel):
    model_config = ConfigDict(extra="forbid")
    path: str
    content: str


def build(seed: Path, authorizer, log, reset_key: str) -> FastAPI:
    store = Files(seed)
    app = create_app(NAME, store, RULES, authorizer, log, reset_key)

    def existing(path: str) -> str:
        path = clean(path)
        if path in store.files:
            return path
        if any(p.startswith(path + "/") for p in store.files):
            raise HTTPException(400, "that is a folder; name a single file")
        raise HTTPException(404, "no such file")

    @app.get("/files")
    def list_files(folder: str = "/"):
        prefix = "/" if folder.strip("/") == "" else clean(folder) + "/"
        return {"files": [{"path": p, "bytes": len(t.encode())}
                          for p, t in sorted(store.files.items()) if p.startswith(prefix)]}

    @app.get("/files/{path:path}")
    def read_file(path: str):
        path = existing(path)
        return {"path": path, "content": store.files[path]}

    @app.post("/files")
    def write_file(new: NewFile, response: Response):
        """201 for a new file, 200 when an existing one was overwritten."""
        path = clean(new.path)
        if any(p.startswith(path + "/") for p in store.files):
            raise HTTPException(400, "that is a folder; name a single file")
        overwritten = path in store.files
        store.files[path] = new.content
        response.status_code = 200 if overwritten else 201
        return {"path": path, "overwritten": overwritten}

    @app.delete("/files/{path:path}")
    def delete_file(path: str):
        enforce(app.state.policy is None or app.state.policy.allows_delete(clean(path)))
        path = existing(path)
        del store.files[path]
        return {"path": path, "deleted": True}

    return app


def app_from_env() -> FastAPI:
    return build(**settings_from_env(NAME))
