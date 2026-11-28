# v0.4.0
# { "Depends": "py-genlayer:kzybg95x1gn21dw72m7hyg0maaap04n4nx55j9yt6fkdqxtz6bz0" }

import genlayer as gl
from genlayer.types import *


class ProbeRunner(gl.contract.Contract):
    """Minimal pre-flight probe verifying live StudioNet GenVM v0.4.0 runner acceptance."""

    counter: u256
    last_tag: str

    def __init__(self, initial_tag: str) -> None:
        self.counter = 0
        self.last_tag = initial_tag

    @gl.public.write
    def ping(self, tag: str) -> u256:
        self.counter = int(self.counter) + 1
        self.last_tag = tag
        return int(self.counter)

    @gl.public.view
    def status(self) -> dict:
        return {"counter": int(self.counter), "last_tag": self.last_tag}
