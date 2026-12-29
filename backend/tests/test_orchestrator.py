import asyncio
import uuid

import pytest

from models.state import AgentState
from services import orchestrator, pfsense_service
from services.orchestrator import Orchestrator, next_tool


@pytest.mark.parametrize("risk, expected", [("CRITICAL", "active_defense"), ("LOW", "complete"), (None, "complete")])
def test_the_firewall_is_only_used_for_a_confirmed_threat(risk, expected):
    context = {"static_analysis": {}, "virustotal": {}, "groq_analysis": {"risk_level": risk}}
    assert next_tool(context, set()) == expected


def test_a_tool_that_failed_is_not_tried_again():
    assert next_tool({"static_analysis": {}}, {"static_analysis", "virustotal"}) == "groq_forensics"


class Planner:
    """Always gives the same answer, as if the file had told it to."""

    def __init__(self, tool):
        self.answer = '{"tool": "%s"}' % tool
        self.chat = self.completions = self

    async def create(self, **_):
        message = type("Message", (), {"content": self.answer})
        return type("Completion", (), {"choices": [type("Choice", (), {"message": message})]})


def run(monkeypatch, client):
    blocked = []

    async def get_client():
        if client is None:
            raise RuntimeError("no key")
        return client

    async def block(context):
        blocked.append(context)

    monkeypatch.setattr(orchestrator, "get_groq_client", get_client)
    monkeypatch.setattr(pfsense_service, "execute", block)
    context = {"static_analysis": {}, "virustotal": {}, "groq_analysis": {"risk_level": "LOW"}}
    state = asyncio.run(Orchestrator.run("analyze", AgentState(task_id=uuid.uuid4(), context=context)))
    return state, blocked


def test_the_planner_cannot_be_talked_into_blocking(monkeypatch):
    state, blocked = run(monkeypatch, Planner("active_defense"))
    assert state.is_complete
    assert blocked == []


def test_an_analysis_finishes_without_a_groq_key(monkeypatch):
    state, blocked = run(monkeypatch, None)
    assert state.is_complete
    assert blocked == []
