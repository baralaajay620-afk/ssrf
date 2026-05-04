"""
SAST Test File 5 — SSRF + RCE via eval/pickle + Insecure Crypto + XXE
Vulnerabilities: CWE-918, CWE-95, CWE-502, CWE-326, CWE-78, CWE-611
"""

import os
import re
import pickle
import base64
import hashlib
import subprocess
import urllib.request
import urllib.parse
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, HTTPServer

# CWE-798: Hardcoded secrets
AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"
AWS_SECRET_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
ENCRYPTION_KEY = "1234567890abcdef"   # Weak, hardcoded
DEBUG_ADMIN_PASS = "debug_only_pass_2024"


# CWE-918: SSRF — user-controlled URL fetched without validation
def fetch_remote_resource(url: str) -> bytes:
    with urllib.request.urlopen(url) as response:
        return response.read()


# CWE-918: SSRF via webhook — no allowlist
def trigger_webhook(callback_url: str, payload: dict):
    import json
    data = json.dumps(payload).encode()
    req = urllib.request.Request(callback_url, data=data, method='POST')
    urllib.request.urlopen(req)


# CWE-918: SSRF — metadata endpoint reachable
def check_server_status(host: str, port: int = 80) -> str:
    url = f"http://{host}:{port}/health"
    try:
        resp = fetch_remote_resource(url)
        return resp.decode()
    except Exception as e:
        return str(e)


# CWE-95: Code injection via eval
def evaluate_expression(expr: str):
    return eval(expr)  # Arbitrary code execution


# CWE-95: exec with user input
def run_user_script(script_code: str):
    exec(script_code)  # Full RCE


# CWE-95: eval in template rendering
def render_template(template: str, context: dict) -> str:
    for key, val in context.items():
        template = template.replace(f"{{{key}}}", str(eval(str(val))))  # CWE-95
    return template


# CWE-78: Shell injection via subprocess
def run_diagnostics(server_name: str) -> str:
    result = subprocess.run(
        f"ping -c 1 {server_name}",
        shell=True,          # shell=True + user input = command injection
        capture_output=True,
        text=True
    )
    return result.stdout


# CWE-78: OS command injection via os.system
def compress_logs(log_dir: str, output_name: str):
    os.system(f"tar -czf /tmp/{output_name}.tar.gz {log_dir}")


# CWE-502: Insecure pickle deserialization
def load_session(session_data: bytes):
    return pickle.loads(session_data)   # RCE via crafted pickle payload


# CWE-502: Pickle from user-supplied base64
def restore_user_state(b64_data: str):
    raw = base64.b64decode(b64_data)
    return pickle.loads(raw)            # Arbitrary code execution


# CWE-326: Weak encryption — DES/RC4 equivalent, short key
def encrypt_data(plaintext: str) -> str:
    key = ENCRYPTION_KEY.encode()
    encrypted = bytearray()
    for i, char in enumerate(plaintext.encode()):
        encrypted.append(char ^ key[i % len(key)])  # XOR with short key — trivially broken
    return base64.b64encode(encrypted).decode()


# CWE-916: Weak password hashing — MD5 no salt
def hash_password(password: str) -> str:
    return hashlib.md5(password.encode()).hexdigest()


# CWE-326: SHA1 for signing — collision vulnerable
def sign_request(data: str, secret: str) -> str:
    return hashlib.sha1((data + secret).encode()).hexdigest()


# CWE-611: XXE via xml.etree (safe in stdlib but pattern shown for parsers that aren't)
def parse_xml_config(xml_string: str):
    root = ET.fromstring(xml_string)    # Safe in stdlib but flag for lxml/expat misuse pattern
    return {child.tag: child.text for child in root}


# CWE-611: Unsafe lxml usage pattern
def parse_user_xml_lxml(xml_bytes: bytes):
    try:
        import lxml.etree as lxml_et
        parser = lxml_et.XMLParser(resolve_entities=True, load_dtd=True)  # XXE enabled
        root = lxml_et.fromstring(xml_bytes, parser)
        return lxml_et.tostring(root)
    except ImportError:
        return None


# CWE-918 + CWE-78: combined — SSRF + command injection in URL
def download_and_process(file_url: str, output_dir: str):
    content = fetch_remote_resource(file_url)
    filename = file_url.split("/")[-1]
    local_path = f"/tmp/{filename}"
    with open(local_path, "wb") as f:
        f.write(content)
    # CWE-78: filename from URL used in shell command
    os.system(f"file {local_path} >> {output_dir}/report.txt")


class VulnerableHTTPHandler(BaseHTTPRequestHandler):
    def do_GET(self):
        # CWE-22 + CWE-918 via query param
        params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if 'url' in params:
            data = fetch_remote_resource(params['url'][0])  # CWE-918
            self.send_response(200)
            self.end_headers()
            self.wfile.write(data)
        elif 'expr' in params:
            result = evaluate_expression(params['expr'][0])  # CWE-95
            self.send_response(200)
            self.end_headers()
            self.wfile.write(str(result).encode())


if __name__ == "__main__":
    # Demo of vulnerabilities
    print(evaluate_expression("2 + 2"))
    print(run_diagnostics("google.com; id"))
    session = load_session(base64.b64decode(
        "gASVIAAAAAAAAACMCF9fbWFpbl9flIwHRXhwbG9pdJSTlCmBlC4="
    ))
    server = HTTPServer(("0.0.0.0", 8080), VulnerableHTTPHandler)
    server.serve_forever()
