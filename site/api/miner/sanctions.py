"""POST /api/miner/sanctions  {"name": "..."}  -> SANCTIONS_SCREENING_MATCH_GENERAL, checked against OFAC lists."""
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "_touchstone"))
import core  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        core.handle(self, core.SANCTIONS, ["name"])

    def do_GET(self):
        core.describe(self, core.SANCTIONS, {"name": "Wagner Group"})
