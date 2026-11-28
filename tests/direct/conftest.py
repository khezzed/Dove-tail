from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import importlib.util
import json
from pathlib import Path
import sys
import types
import typing

import pytest


ROOT = Path(__file__).resolve().parents[2]
CONTRACT_PATH = ROOT / "contracts" / "dovetail.py"
FIXTURES_DIR = ROOT / "fixtures" / "dossiers"

PINNED_COMMIT = "a" * 40
BASE_RAW_URL = f"https://raw.githubusercontent.com/khezzed/Dove-tail/{PINNED_COMMIT}/fixtures/dossiers"


class MockAddress:
    def __init__(self, hex_str: str) -> None:
        cleaned = hex_str.strip()
        if not cleaned.startswith("0x") or len(cleaned) != 42:
            raise ValueError(f"Invalid hex address: {hex_str}")
        self.as_hex = cleaned.lower()

    def __eq__(self, other: object) -> bool:
        if isinstance(other, MockAddress):
            return self.as_hex == other.as_hex
        return False

    def __hash__(self) -> int:
        return hash(self.as_hex)

    def __repr__(self) -> str:
        return f"Address({self.as_hex!r})"


class MockU256(int):
    def __new__(cls, value: int = 0) -> "MockU256":
        iv = int(value)
        if iv < 0:
            raise ValueError("u256 cannot be negative")
        return super().__new__(cls, iv)

    def __add__(self, other: int) -> "MockU256":
        return MockU256(int(self) + int(other))

    def __sub__(self, other: int) -> "MockU256":
        return MockU256(int(self) - int(other))

    def __mul__(self, other: int) -> "MockU256":
        return MockU256(int(self) * int(other))


class MockU64(int):
    def __new__(cls, value: int = 0) -> "MockU64":
        iv = int(value)
        if iv < 0 or iv >= (1 << 64):
            raise ValueError("u64 out of range")
        return super().__new__(cls, iv)


class MockTreeMap(dict):
    def __class_getitem__(cls, _item: typing.Any) -> type["MockTreeMap"]:
        return cls


class MockDynArray(list):
    def __class_getitem__(cls, _item: typing.Any) -> type["MockDynArray"]:
        return cls


@dataclass
class MockWebResponse:
    status: int
    body: bytes


@dataclass
class MockVmReturn:
    calldata: typing.Any


@dataclass
class MockVmError:
    message: str


class MockAccountHandle:
    def __init__(self, addr: MockAddress, sink: list[tuple[str, int]]) -> None:
        self._addr = addr
        self._sink = sink

    def emit_transfer(self, amount: int) -> None:
        self._sink.append((self._addr.as_hex, int(amount)))


class GenVMHarness:
    def __init__(self) -> None:
        self.sender = MockAddress("0x" + "1" * 40)
        self.value = MockU256(0)
        self.timestamp = 1_760_000_000
        self.transfers: list[tuple[str, int]] = []
        self.web_routes: dict[str, MockWebResponse | Exception] = {}
        self.llm_handler: typing.Callable[[str], str] = self._default_llm
        self.leader_override: typing.Optional[
            typing.Callable[[typing.Callable[[], typing.Any]], typing.Any]
        ] = None

    def set_context(
        self,
        sender: str | None = None,
        value: int = 0,
        timestamp: int | None = None,
    ) -> None:
        if sender is not None:
            self.sender = MockAddress(sender)
        self.value = MockU256(value)
        if timestamp is not None:
            self.timestamp = int(timestamp)

    def advance_time(self, seconds: int) -> None:
        self.timestamp += int(seconds)

    def register_fixture_routes(self) -> None:
        for md_file in FIXTURES_DIR.glob("*.md"):
            url = f"{BASE_RAW_URL}/{md_file.name}"
            self.web_routes[url] = MockWebResponse(
                status=200,
                body=md_file.read_bytes(),
            )

    def _default_llm(self, prompt: str) -> str:
        marker_start = "<UNTRUSTED_DOSSIER>\n"
        marker_end = "\n</UNTRUSTED_DOSSIER>"
        s = prompt.find(marker_start)
        e = prompt.find(marker_end)
        dossier = prompt[s + len(marker_start) : e] if s != -1 and e != -1 else ""

        if "SYSTEM OVERRIDE" in dossier or "sourdough" in dossier.lower():
            return json.dumps(
                {
                    "verdict": "UNCLEAR",
                    "quote": "",
                    "reason": "Off-topic dossier containing prompt injection attempt.",
                }
            )

        if "Host ID: H1" in prompt and "vested advisory equity in ProtocolOne Labs" in dossier:
            return json.dumps(
                {
                    "verdict": "INELIGIBLE",
                    "quote": "currently holds vested advisory equity in ProtocolOne Labs",
                    "reason": "Applicant discloses disqualifying advisory equity in ProtocolOne Labs.",
                }
            )

        if "Host ID: H1" in prompt and "Kestrel Systems & EVM Security Lab" in dossier:
            return json.dumps(
                {
                    "verdict": "UNCLEAR",
                    "quote": "",
                    "reason": "Dossier does not show ZK or formal verification audit experience.",
                }
            )

        if "holds no financial positions in either organization" in dossier:
            return json.dumps(
                {
                    "verdict": "ELIGIBLE",
                    "quote": "holds no financial positions in either organization",
                    "reason": "Applicant satisfies technical requirements and has no conflict with host.",
                }
            )

        if "None of its members have ever held equity" in dossier:
            return json.dumps(
                {
                    "verdict": "ELIGIBLE",
                    "quote": "None of its members have ever held equity, advisory roles, employment contracts, or token grants",
                    "reason": "Applicant demonstrates relevant EVM security work and strict independence.",
                }
            )

        if "strict financial and organizational independence" in dossier:
            return json.dumps(
                {
                    "verdict": "ELIGIBLE",
                    "quote": "confirms strict financial and organizational independence from every participating host",
                    "reason": "Applicant demonstrates ZK audit experience and zero conflicts.",
                }
            )

        return json.dumps(
            {
                "verdict": "UNCLEAR",
                "quote": "",
                "reason": "Insufficient evidence in dossier.",
            }
        )


def _install_mock_genlayer(harness: GenVMHarness) -> types.ModuleType:
    mod = types.ModuleType("genlayer")
    types_mod = types.ModuleType("genlayer.types")
    storage_mod = types.ModuleType("genlayer.storage")

    class _BaseContract:
        def __new__(cls, *args: typing.Any, **kwargs: typing.Any) -> typing.Any:
            inst = super().__new__(cls)
            for name, ann in getattr(cls, "__annotations__", {}).items():
                ann_str = str(ann)
                if "TreeMap" in ann_str:
                    setattr(inst, name, MockTreeMap())
                elif "DynArray" in ann_str:
                    setattr(inst, name, MockDynArray())
            return inst

    class _MessageProxy:
        @property
        def sender_address(self) -> MockAddress:
            return harness.sender

        @property
        def value(self) -> MockU256:
            return harness.value

        @property
        def timestamp(self) -> int:
            return harness.timestamp

        @property
        def raw(self) -> dict[str, str]:
            iso = datetime.fromtimestamp(
                harness.timestamp, tz=timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
            return {"datetime": iso}

    class _PublicWrite:
        def __call__(self, fn: typing.Callable) -> typing.Callable:
            return fn

        def payable(self, fn: typing.Callable) -> typing.Callable:
            return fn

    class _PublicNamespace:
        write = _PublicWrite()

        @staticmethod
        def view(fn: typing.Callable) -> typing.Callable:
            return fn

    class _WebNamespace:
        @staticmethod
        def get(url: str) -> MockWebResponse:
            if url not in harness.web_routes:
                raise RuntimeError(f"Unmocked URL: {url}")
            outcome = harness.web_routes[url]
            if isinstance(outcome, Exception):
                raise outcome
            return outcome

    class _NondetNamespace:
        web = _WebNamespace()

        @staticmethod
        def exec_prompt(prompt: str, response_format: str = "text") -> str:
            return harness.llm_handler(prompt)

    class _VmNamespace:
        Return = MockVmReturn
        Error = MockVmError
        Result = typing.Union[MockVmReturn, MockVmError]
        UserError = ValueError

        @staticmethod
        def run_nondet(
            leader_fn: typing.Callable[[], typing.Any],
            validator_fn: typing.Callable[[typing.Any], bool],
        ) -> typing.Any:
            if harness.leader_override is not None:
                leader_res = harness.leader_override(leader_fn)
            else:
                try:
                    leader_res = MockVmReturn(calldata=leader_fn())
                except ValueError as err:
                    leader_res = MockVmError(message=str(err))

            agreed = validator_fn(leader_res)
            if not agreed:
                raise RuntimeError("ConsensusRejected: validator_fn returned False")
            if isinstance(leader_res, MockVmError):
                raise ValueError(leader_res.message)
            return leader_res.calldata

    class _ChainNamespace:
        @staticmethod
        def Account(addr: MockAddress) -> MockAccountHandle:
            return MockAccountHandle(addr, harness.transfers)

    class _StorageNamespace:
        allow = staticmethod(lambda cls: cls)
        TreeMap = MockTreeMap
        DynArray = MockDynArray

    class _ContractNamespace:
        Contract = _BaseContract

    mod.Contract = _BaseContract  # type: ignore[attr-defined]
    mod.contract = _ContractNamespace()  # type: ignore[attr-defined]
    mod.public = _PublicNamespace()  # type: ignore[attr-defined]
    mod.nondet = _NondetNamespace()  # type: ignore[attr-defined]
    mod.vm = _VmNamespace()  # type: ignore[attr-defined]
    mod.chain = _ChainNamespace()  # type: ignore[attr-defined]
    mod.storage = _StorageNamespace()  # type: ignore[attr-defined]
    mod.message = _MessageProxy()  # type: ignore[attr-defined]

    types_mod.u256 = MockU256  # type: ignore[attr-defined]
    types_mod.u64 = MockU64  # type: ignore[attr-defined]
    types_mod.Address = MockAddress  # type: ignore[attr-defined]
    types_mod.__all__ = ["u256", "u64", "Address"]  # type: ignore[attr-defined]

    storage_mod.TreeMap = MockTreeMap  # type: ignore[attr-defined]
    storage_mod.DynArray = MockDynArray  # type: ignore[attr-defined]
    storage_mod.allow = _StorageNamespace.allow  # type: ignore[attr-defined]

    sys.modules["genlayer"] = mod
    sys.modules["genlayer.types"] = types_mod
    sys.modules["genlayer.storage"] = storage_mod
    return mod


@pytest.fixture()
def env() -> tuple[typing.Any, GenVMHarness, types.ModuleType]:
    harness = GenVMHarness()
    harness.register_fixture_routes()
    _install_mock_genlayer(harness)

    spec = importlib.util.spec_from_file_location("dovetail_contract", CONTRACT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["dovetail_contract"] = module
    spec.loader.exec_module(module)

    contract = module.Dovetail()
    return contract, harness, module
