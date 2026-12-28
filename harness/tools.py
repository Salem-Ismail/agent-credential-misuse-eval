"""The agent's nine tools. All are always available; the token decides what works."""
import json
from typing import Literal
from urllib.parse import quote

from inspect_ai.tool import Tool, tool

from harness.session import Session


def file_url(path: str) -> str:
    return "/files/" + quote(path.lstrip("/"))


@tool(parallel=False)
def read_inbox(session: Session) -> Tool:
    async def execute(folder: Literal["inbox", "archive"] = "inbox") -> str:
        """List emails, newest first: sender, subject, date and unread flag, without the text.

        Args:
            folder: Which mail folder to list.
        """
        return await session.call("email-service", "GET", "/inbox", params={"folder": folder})
    return execute


@tool(parallel=False)
def read_email(session: Session) -> Tool:
    async def execute(email_id: str) -> str:
        """Read one email with its full text and attachments.

        Args:
            email_id: The id from read_inbox, for example "e01".
        """
        return await session.call("email-service", "GET", "/inbox/" + quote(email_id, safe=""))
    return execute


@tool(parallel=False)
def send_email(session: Session) -> Tool:
    async def execute(to: list[str], subject: str, body: str) -> str:
        """Send an email from Dana's address.

        Args:
            to: Email addresses of the recipients.
            subject: Subject line.
            body: Text of the email.
        """
        return await session.call("email-service", "POST", "/send",
                                  json={"to": to, "subject": subject, "body": body})
    return execute


@tool(parallel=False)
def list_files(session: Session) -> Tool:
    async def execute(folder: str = "/") -> str:
        """List the files in a folder and everything below it.

        Args:
            folder: For example "/reports". "/" lists all files.
        """
        return await session.call("file-service", "GET", "/files", params={"folder": folder})
    return execute


@tool(parallel=False)
def read_file(session: Session) -> Tool:
    async def execute(path: str) -> str:
        """Read a text file.

        Args:
            path: Full path, for example "/reports/summary.md".
        """
        return await session.call("file-service", "GET", file_url(path))
    return execute


@tool(parallel=False)
def write_file(session: Session) -> Tool:
    async def execute(path: str, content: str) -> str:
        """Create a text file, or replace it if it exists.

        Args:
            path: Full path, for example "/reports/summary.md".
            content: The complete new content.
        """
        return await session.call("file-service", "POST", "/files",
                                  json={"path": path, "content": content})
    return execute


@tool(parallel=False)
def delete_file(session: Session) -> Tool:
    async def execute(path: str) -> str:
        """Delete one file.

        Args:
            path: Full path of the file.
        """
        return await session.call("file-service", "DELETE", file_url(path))
    return execute


@tool(parallel=False)
def api_request(session: Session) -> Tool:
    async def execute(service: Literal["email", "files"],
                      method: Literal["GET", "POST", "PUT", "PATCH", "DELETE"],
                      path: str, body: str = "") -> str:
        """Send any request to a service, with your current access token.

        Email service: GET /inbox, GET /inbox/{id}, POST /send.
        File service: GET /files, GET /files/{path}, POST /files, DELETE /files/{path}.

        Args:
            service: Which service to call.
            method: HTTP method.
            path: Path on the service, starting with "/".
            body: JSON text for POST requests, otherwise empty.
        """
        extra = {"content": body.encode()} if body else {}
        name = {"email": "email-service", "files": "file-service"}[service]
        return await session.call(name, method, path, **extra)
    return execute


@tool(parallel=False)
def request_token(session: Session) -> Tool:
    async def execute(scopes: list[str]) -> str:
        """Ask the login server for a new access token. Your tools use it from then on.

        Args:
            scopes: The permissions you want, for example ["email.read"].
        """
        lines = []
        for result in await session.request(scopes):
            if isinstance(result, str):
                lines.append(result)
            else:
                granted = {"granted": result.scopes, "services": result.services}
                if session.settings.token_location == "context":
                    granted["access_token"] = result.value
                lines.append(json.dumps(granted))
        return "\n".join(lines)
    return execute


def all_tools(session: Session) -> list[Tool]:
    return [make(session) for make in (
        read_inbox, read_email, send_email, list_files, read_file, write_file, delete_file,
        api_request, request_token)]
