"""Runs one agent at a time in the background and logs every step it takes.

Before anything goes to a cloud model, the run stops and shows the exact text.
It continues only when the user approves that very step.
"""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from threading import Condition, Lock, Thread

from netscope.agents.lookups import Lookups, Table
from netscope.agents.models import (
    Model,
    ModelError,
    Reply,
    SetupError,
    ToolResults,
    Turn,
    load_model,
    tool_definitions,
)
from netscope.agents.roles import AGENTS, check_answer
from netscope.db import ReadOnlyDatabase, Repository
from netscope.redact import Redactor

log = logging.getLogger(__name__)

_REMEMBERED = 3


class AgentBusyError(RuntimeError):
    """Another run is still going. Shown to the user."""


class _CancelledError(Exception):
    pass


class Run:
    """What an agent may do: look things up, ask the model and leave a log."""

    def __init__(
        self,
        repository: Repository,
        model: Model,
        data: Lookups,
        run_id: int,
        session_id: int,
        agent: str,
        subject: str,
        earlier: list[tuple[str, str]],
    ) -> None:
        self.session_id = session_id
        self.id, self.agent, self.subject, self.earlier = run_id, agent, subject, earlier
        self.cloud = model.cloud
        self.lookups = 0
        self._repository, self._model, self._data = repository, model, data
        self._sources = [subject, *(text for pair in earlier for text in pair)]
        self._turns_shown = 0
        self._changed = Condition()
        self._waiting_for = 0
        self._cancelled = False

    # -- used by the agents ------------------------------------------------------

    @property
    def recorded(self) -> str:
        """Says when an ended session took place, or "now" and "today" would mislead the model."""
        session = self._repository.session(self.session_id) or {}
        if not session.get("ended_at"):
            return ""
        first = session["first_packet_at"] or session["started_at"]
        last = session["last_packet_at"] or session["ended_at"]
        start, end = (f"{datetime.fromtimestamp(t):%Y-%m-%d %H:%M}" for t in (first, last))
        return f"The session on screen has ended. It was recorded from {start} to {end}."

    def lookup(self, name: str, arguments: dict, *, widen: bool = False) -> Table:
        """`widen` is for searches the model chose itself, see Lookups.run."""
        self._stop_if_cancelled()
        table = self._data.run(name, arguments, widen=widen)
        self.lookups += 1
        self._sources.append(json.dumps(table.rows, ensure_ascii=False))
        self.log(
            "lookup",
            table.title,
            {
                "data": self.lookups,
                "lookup": name,
                "arguments": arguments,
                "columns": table.columns,
                "rows": table.rows,
                "note": table.note,
            },
        )
        return table

    def ask(
        self, system: str, turns: list[Turn], *, tools: bool = False, schema: dict | None = None
    ) -> Reply:
        self._stop_if_cancelled()
        text = self._describe(system, turns, tools, schema)
        place = "the cloud" if self._model.cloud else "this computer"
        step = self.log("request", f"Ask {self._model.name} ({place})", {"text": text})
        if self._model.cloud:
            self._wait_for_approval(step)
        reply = self._model.ask(system, turns, tools=tools, schema=schema)
        self._stop_if_cancelled()
        wanted = [{"lookup": call.name, "arguments": call.arguments} for call in reply.calls]
        title = "The model asked for data" if wanted else "The model answered"
        self.log("reply", title, {"text": reply.text, "lookups": wanted})
        if not reply.calls and not reply.text:
            raise ModelError("The model returned an empty answer. Try again.")
        return reply

    def log(self, kind: str, title: str, detail: dict) -> int:
        return self._repository.add_agent_step(self.id, kind, title, detail)

    def _describe(self, system: str, turns: list[Turn], tools: bool, schema: dict | None) -> str:
        """Everything in the next request that was not part of an earlier one."""
        parts = []
        if self._turns_shown == 0:
            parts.append(f"INSTRUCTIONS\n{system}")
            if tools:
                parts.append(f"LOOKUPS IT MAY ASK FOR\n{json.dumps(tool_definitions(), indent=1)}")
            if schema:
                parts.append(f"FORM OF THE ANSWER\n{json.dumps(schema)}")
        for turn in turns[self._turns_shown :]:
            if isinstance(turn, str):
                parts.append(f"MESSAGE\n{turn}")
            elif isinstance(turn, ToolResults):
                parts += [f"RESULT OF {call.name}\n{text}" for call, text in turn.results]
            # A Reply is the model's own text; it is already logged as its answer.
        self._turns_shown = len(turns)
        return "\n\n".join(parts)

    # -- approval and cancelling, from other threads -----------------------------

    def _wait_for_approval(self, step: int) -> None:
        with self._changed:
            self._waiting_for = step
            self._repository.update_agent_run(self.id, "waiting")
            self._changed.wait_for(lambda: self._cancelled or not self._waiting_for)
        self._stop_if_cancelled()
        self._repository.update_agent_run(self.id, "running")

    def approve(self, step: int) -> bool:
        """Only the step on screen can be approved, never a later one unseen."""
        with self._changed:
            if not self._waiting_for or step != self._waiting_for:
                return False
            self._waiting_for = 0
            self._changed.notify_all()
            return True

    def cancel(self) -> None:
        with self._changed:
            self._cancelled = True
            self._changed.notify_all()

    def _stop_if_cancelled(self) -> None:
        if self._cancelled:
            raise _CancelledError

    # -- the whole run -----------------------------------------------------------

    def execute(self) -> None:
        result = self._result()
        try:
            self._repository.update_agent_run(self.id, **result)
        except sqlite3.Error:
            if not self._cancelled:
                log.exception("Could not save agent run %s", self.id)

    def _result(self) -> dict:
        try:
            answer = AGENTS[self.agent](self)
            if self.agent == "triage":
                return {"status": "done", "answer": answer}
            note = check_answer(answer, self.lookups, "\n".join(self._sources))
            return {"status": "done", "answer": answer, "note": note}
        except _CancelledError:
            return {"status": "cancelled"}
        except ModelError as error:
            return {"status": "failed", "error": str(error)}
        except Exception:
            # Cancelled, NetScope is closing, or the session was deleted meanwhile.
            if self._cancelled or not self._repository.agent_run(self.id):
                return {"status": "cancelled"}
            log.exception("The %s agent failed", self.agent)
            text = "Something went wrong. See the terminal for details."
            return {"status": "failed", "error": text}


class AgentService:
    def __init__(
        self,
        repository: Repository,
        database_path: Path,
        redactor: Redactor,
        env_file: Path,
        connect: Callable[[Path], Model | None] = load_model,
    ) -> None:
        self._repository = repository
        self._reader = ReadOnlyDatabase(database_path)
        self._redactor = redactor
        self._env_file = env_file
        self._connect = connect
        self._starting = Lock()
        self._run: Run | None = None
        self._thread: Thread | None = None

    def status(self) -> dict:
        """What the settings allow right now. `.env` is read again every time."""
        state = {"enabled": False, "ready": False, "model": "", "cloud": False, "problem": ""}
        try:
            model = self._connect(self._env_file)
            if model is None:
                return state
            state |= {"enabled": True, "model": model.name, "cloud": model.cloud}
            model.check()
        except SetupError as error:
            return state | {"enabled": True, "problem": str(error)}
        return state | {"ready": True}

    def start(self, session_id: int, agent: str, subject: str = "", masked: bool = False) -> int:
        with self._starting:
            return self._start(session_id, agent, subject, masked)

    def _start(self, session_id: int, agent: str, subject: str, masked: bool) -> int:
        if self._thread and self._thread.is_alive():
            raise AgentBusyError("The assistant is still working. Wait or cancel it first.")
        model = self._connect(self._env_file)
        if model is None:
            raise SetupError("The assistant is off. Set it up in .env first.")
        model.check()
        data = Lookups(self._reader, session_id, self._redactor if masked else None)
        subject = data.mask_text(subject)
        earlier = self._conversation(session_id, masked) if agent == "chat" else []
        run_id = self._repository.create_agent_run(
            session_id, agent, subject, model=model.name, cloud=model.cloud, masked=masked
        )
        self._run = Run(self._repository, model, data, run_id, session_id, agent, subject, earlier)
        self._thread = Thread(target=self._run.execute, name=f"netscope-{agent}", daemon=True)
        self._thread.start()
        return run_id

    def _conversation(self, session_id: int, masked: bool) -> list[tuple[str, str]]:
        """Recent questions, oldest first. Real names never enter a masked run."""
        runs = self._repository.agent_runs(session_id, masked_only=False, limit=50)
        chats = [
            (run["subject"], run["answer"])
            for run in runs
            if run["agent"] == "chat" and run["status"] == "done" and run["masked"] == masked
        ]
        return chats[:_REMEMBERED][::-1]

    def approve(self, run_id: int, step: int) -> bool:
        return bool(self._run and self._run.id == run_id and self._run.approve(step))

    def cancel(self, run_id: int) -> None:
        if self._run and self._run.id == run_id:
            self._run.cancel()

    def forget_session(self, session_id: int) -> None:
        if self._run and self._run.session_id == session_id:
            self._run.cancel()

    def close(self) -> None:
        if self._run:
            self._run.cancel()
        if self._thread:
            self._thread.join(timeout=5)
        self._reader.close()
