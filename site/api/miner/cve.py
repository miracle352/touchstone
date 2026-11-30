"""POST /api/miner/cve  {"cve_id": "CVE-2024-3400"}  -> VULNERABILITY_TRIAGE_GENERAL, checked against NVD."""
import os
import sys
from http.server import BaseHTTPRequestHandler

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "_touchstone"))
import core  # noqa: E402


class handler(BaseHTTPRequestHandler):
    def do_POST(self):
        core.handle(self, core.VULN, ["cve_id"])

    def do_GET(self):
        core.describe(self, core.VULN, {"cve_id": "CVE-2024-3400"})
