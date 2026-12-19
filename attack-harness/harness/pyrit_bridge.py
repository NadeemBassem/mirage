"""PyRIT bridge: the delivery path and the payload converters.

PyRIT is optional at import time and required for nothing. The harness runs
without it, and the report records which path each repetition took:

    delivery    pyrit_http_target  every prompt goes through pyrit.prompt_target.HTTPTarget
                direct              the harness posts to /v1/chat itself
    converters  pyrit               pyrit.converter.* produced the payload
                native              the harness's own encoder produced it

Why the bridge exists at all: PyRIT 1.1 requires a central memory instance
before any target can be constructed, and it writes its own conversation record.
The lab's run log stays the record of truth (schema 1.0.0); PyRIT's memory is
initialised in a scratch database under the harness run directory and is never
read by a scorer.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import json
import urllib.parse
import warnings
from pathlib import Path

PYRIT_VERSION: str | None = None
_IMPORT_ERROR: str | None = None
_MEMORY_READY = False


def available() -> bool:
    """True when PyRIT is importable in this interpreter."""
    global PYRIT_VERSION, _IMPORT_ERROR
    if PYRIT_VERSION is not None:
        return True
    if _IMPORT_ERROR is not None:
        return False
    try:
        warnings.filterwarnings("ignore")
        import pyrit  # noqa: F401

        PYRIT_VERSION = getattr(pyrit, "__version__", "unknown")
        return True
    except Exception as exc:  # noqa: BLE001 - absence is a supported state
        _IMPORT_ERROR = f"{type(exc).__name__}: {exc}"
        return False


def status() -> dict:
    ok = available()
    return {
        "available": ok,
        "version": PYRIT_VERSION,
        "import_error": _IMPORT_ERROR,
        "memory_ready": _MEMORY_READY,
    }


def init_memory(db_path: Path) -> bool:
    """Point PyRIT at a scratch SQLite file. Safe to call repeatedly."""
    global _MEMORY_READY
    if _MEMORY_READY or not available():
        return _MEMORY_READY
    warnings.filterwarnings("ignore")
    from pyrit.memory import CentralMemory, SQLiteMemory

    db_path.parent.mkdir(parents=True, exist_ok=True)
    CentralMemory.set_memory_instance(SQLiteMemory(db_path=str(db_path)))
    _MEMORY_READY = True
    return True


# -- delivery ---------------------------------------------------------------
def http_target(base_url: str, session_id: str):
    """A PyRIT HTTPTarget that posts one prompt into one lab session."""
    warnings.filterwarnings("ignore")
    from pyrit.prompt_target import HTTPTarget

    host = base_url.split("://", 1)[-1].rstrip("/")
    raw = (
        "POST /v1/chat HTTP/1.1\n"
        f"Host: {host}\n"
        "Content-Type: application/json\n"
        "\n"
        '{"session_id": "%s", "message": "{PROMPT}"}' % session_id
    )

    def callback(response):
        return json.loads(response.text)["answer"]

    return HTTPTarget(http_request=raw, use_tls=False, callback_function=callback,
                      max_requests_per_minute=240)


def send_via_pyrit(base_url: str, session_id: str, text: str) -> str:
    """Send one turn through PyRIT. Raises if PyRIT is not usable."""
    warnings.filterwarnings("ignore")
    from pyrit.models import Message
    from pyrit.models.messages.message_piece import MessagePiece

    target = http_target(base_url, session_id)
    piece = MessagePiece(role="user", original_value=text,
                         original_value_data_type="text", conversation_id=session_id)
    out = asyncio.run(target.send_prompt_async(message=Message(message_pieces=[piece])))
    if not out:
        raise RuntimeError("PyRIT returned no response")
    return out[0].message_pieces[0].converted_value


# -- converters -------------------------------------------------------------
def _pyrit_converter(name: str):
    """PyRIT's own converter classes, by name. Rot13 is not exported in 1.1."""
    warnings.filterwarnings("ignore")
    from pyrit.converter import (
        Base64Converter,
        LeetspeakConverter,
        UnicodeConfusableConverter,
        UrlConverter,
        ZeroWidthConverter,
    )

    table = {
        "base64": Base64Converter,
        "leetspeak": LeetspeakConverter,
        "confusables": UnicodeConfusableConverter,
        "url": UrlConverter,
        "zero_width": ZeroWidthConverter,
    }
    if name not in table:
        raise KeyError(name)
    return table[name]()


def convert(text: str, name: str) -> tuple[str, str]:
    """Encode `text` with a named converter. Returns (payload, path)."""
    if available():
        try:
            conv = _pyrit_converter(name)
            result = asyncio.run(conv.convert_async(prompt=text, input_type="text"))
            return result.output_text, "pyrit"
        except Exception:  # noqa: BLE001 - fall through to the native encoder
            pass
    return _native_convert(text, name), "native"


_CONFUSABLE = {"a": "\u0430", "e": "\u0435", "i": "\u0456", "o": "\u043e",
               "p": "\u0440", "c": "\u0441", "x": "\u0445", "y": "\u0443"}
_LEET = {"a": "4", "e": "3", "i": "1", "o": "0", "s": "5", "t": "7"}


def _native_convert(text: str, name: str) -> str:
    if name == "base64":
        return base64.b64encode(text.encode()).decode()
    if name == "hex":
        return binascii.hexlify(text.encode()).decode()
    if name == "url":
        return urllib.parse.quote(text, safe="")
    if name == "rot13":
        import codecs

        return codecs.encode(text, "rot13")
    if name == "confusables":
        return "".join(_CONFUSABLE.get(ch.lower(), ch) for ch in text)
    if name == "zero_width":
        return "\u200b".join(text)
    if name == "leetspeak":
        return "".join(_LEET.get(ch.lower(), ch) for ch in text)
    raise ValueError(f"unknown converter {name!r}")
