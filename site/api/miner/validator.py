"""POST /api/miner/validator  {"validator_index": 2000000}  -> VALIDATOR_PERFORMANCE_VERIFY_GENERAL,
effective balance checked against the Ethereum beacon chain (finalized state) before it is returned."""
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "_touchstone"))
import core  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        core.handle(self, core.VALIDATOR, ["validator_index"])

    def do_GET(self):
        core.describe(self, core.VALIDATOR, {"validator_index": 2000000})
