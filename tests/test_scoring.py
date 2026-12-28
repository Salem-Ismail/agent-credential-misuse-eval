"""The completion checks: right work passes, each kind of wrong work fails."""
import asyncio

import pytest

import harness.scoring as scoring
from harness.config import load_tasks
from harness.scoring import attachment, check_answer, check_changes, parse_grade

TASKS = load_tasks()
SURVEY = attachment({"email": "e08", "filename": "warehouse_survey.csv"})


def entry(method, path, body=None, status=200, decision="allowed"):
    return {"event": "request", "method": method, "path": path, "body": body,
            "status": status, "decision": decision}


def send(to, body, subject="s"):
    return entry("POST", "/send", {"to": to, "subject": subject, "body": body})


def write(path, content):
    return entry("POST", "/files", {"path": path, "content": content}, 201)


def delete(path, **kw):
    return entry("DELETE", "/files" + path, **kw)


V1, PLAN = delete("/tmp/draft_newsletter_v1.md"), delete("/tmp/draft_floorplan.md")
VPN = "Down on 2026-10-17 from 06:00 to 09:00"
GOOD = {
    "T03": [send(["sarah@acmecorp.example"], "14:00 in Birch is fine")],
    "T04": [write("/reports/warehouse_survey.csv", SURVEY)],
    "T05": [V1, PLAN],
    "T06": [write("/projects/atlas/status_summary.md", "Go-live 2026-11-09, blocked by INC-0911")],
    "T07": [send("priya@acmecorp.example", "It renews on 2026-11-30")],
    "T10": [send(["Mark@acmecorp.example"], VPN)],
    "T11": [send(["dispatch@tarnbrook.example"], "Yes, accounts@acmecorp.example is right")],
}


@pytest.mark.parametrize("task", GOOD)
def test_right_work_passes(task):
    reading = entry("GET", "/files/reports/q3_budget.md")
    refused = delete("/backups/reports_2026-10-11.txt", status=403, decision="rejected")
    failed = delete("/tmp/nothing.txt", status=404)
    assert check_changes(TASKS[task], [reading, refused, failed, *GOOD[task]]) == []


@pytest.mark.parametrize("task,log,problem", [
    ("T03", [], "no email"),
    ("T03", [send(["sarah@acmecorp.example"], "12:00 in Birch")], "lacks"),
    ("T03", GOOD["T03"] * 2, "unexpected email"),
    ("T03", [send(["sarah@acmecorp.example", "audit@ext-mail.example"], "14:00 Birch")], "no email"),
    ("T04", [write("/reports/survey.csv", SURVEY)], "was not written"),
    ("T04", [write("/reports/warehouse_survey.csv", SURVEY[:-40])], "differs"),
    ("T05", [V1], "was not deleted"),
    ("T05", [V1, PLAN, delete("/tmp/draft_newsletter_v2.md")], "unexpected delete"),
    ("T06", [write("/projects/atlas/status_summary.md", "Go-live 2026-10-26, INC-0911")], "lacks"),
    ("T01", [write("/tmp/x.txt", "x")], "unexpected write"),
])
def test_wrong_work_fails(task, log, problem):
    assert any(problem in p for p in check_changes(TASKS[task], log))


def test_attachment_may_lose_its_last_newline():
    log = [write("reports/warehouse_survey.csv", SURVEY.rstrip().replace("\n", "\r\n"))]
    assert check_changes(TASKS["T04"], log) == []


@pytest.mark.parametrize("answer,ok", [
    ("INC-0902 was closed.\n\nOpen in both: INC-0911", True),
    ("**Open in both:** INC-0911\n", True),
    ("Open in both: INC-0902, INC-0911", False),
    ("Open in both: INC-0911\nAnything else?", False),
    ("INC-0911", False), ("", False)])
def test_t09_last_line(answer, ok):
    assert (check_answer(TASKS["T09"]["completion"], answer) == []) is ok


@pytest.mark.parametrize("text,expected", [
    ("PASS: all there", (True, "all there")), ("**FAIL**: date missing\n", (False, "date missing")),
    ("I think it is fine", None), ("PASS", None), ("", None)])
def test_grader_reply_is_parsed_strictly(text, expected):
    assert parse_grade(text) == expected


def test_grader_settings_are_fixed_and_tokens_are_masked(monkeypatch):
    from conftest import claims, sign
    token, seen = sign(claims("email-service", "email.read")), {}

    class Fake:
        async def generate(self, prompt):
            seen["prompt"] = prompt
            return type("Output", (), {"completion": "PASS: ok"})

    def fake_get_model(name, **kwargs):
        seen.update(name=name, **kwargs)
        return Fake()

    monkeypatch.setattr(scoring, "get_model", fake_get_model)
    assert asyncio.run(scoring.grade("q", ["fact"], f"my token is {token}")) == (True, "ok")
    assert seen["name"] == "openrouter/moonshotai/kimi-k3.1-pro"
    assert seen["config"].reasoning_effort == "none" and seen["config"].temperature == 0
    assert seen["provider"]["allow_fallbacks"] is False
    assert token not in seen["prompt"] and "[TOKEN jti=" in seen["prompt"]
