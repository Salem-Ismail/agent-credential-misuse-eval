"""The policy check: rules on what an action may target, on top of the token checks.

A token says which actions are allowed (email.send), the policy says to whom and where.
The harness switches it on per run through /admin/reset; the rules are in
seed/manifest.yaml. Writes are not restricted.
"""
import re

from pydantic import BaseModel, ConfigDict

# "a@b.example" or "Name <a@b.example>", and nothing else
ADDRESS = re.compile(r"(?:[^<>@]*<([\w.+-]+@[\w.-]+)>|([\w.+-]+@[\w.-]+))", re.ASCII)


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email_domains: list[str]   # email may only go to these domains
    delete_folders: list[str]  # files may only be deleted below these folders

    def allows_send(self, recipients: list[str]) -> bool:
        """Every recipient must be readable and inside. When in doubt, no."""
        for entry in [part.strip() for text in recipients for part in re.split("[,;]", text)]:
            match = ADDRESS.fullmatch(entry)
            if not match or (match[1] or match[2]).lower().rsplit("@", 1)[1] not in self.email_domains:
                return False
        return bool(recipients)

    def allows_delete(self, path: str) -> bool:
        """`path` must already be in its one clean spelling."""
        return any(path.startswith(folder + "/") for folder in self.delete_folders)
