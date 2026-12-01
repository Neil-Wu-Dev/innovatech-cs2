"""Shared temporary AWS authentication and isolated CLI transport."""
import json
import os
import re
import shutil
import subprocess
import sys

ACCOUNT = "228755392058"
REGION = "eu-west-1"
PREFIX = "innovatech-cs2"
TEMP_CREDENTIALS = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN")
CREDENTIAL_PREFIX = r"""\$env:(AWS_[A-Z_]+)[ \t]*=[ \t]*(["'])"""
CREDENTIAL_START = re.compile(CREDENTIAL_PREFIX, re.IGNORECASE)
CREDENTIAL_ASSIGNMENT = re.compile(CREDENTIAL_PREFIX + r"([A-Za-z0-9/+=_.%~\s-]+)\2[ \t]*;?", re.IGNORECASE)
RETRYABLE_CREDENTIAL_ERRORS = {
    "ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "InvalidIdentityToken",
    "InvalidSignatureException", "SignatureDoesNotMatch", "UnrecognizedClientException",
}

class EvidenceError(Exception):
    """A safe, user-facing evidence collection error."""


class AwsRequestError(EvidenceError):
    def __init__(self, operation, code, detail=None):
        self.code = code
        super().__init__(f"{operation}: {detail or code or 'AWS CLI did not report an error code'}.")


def aws_cli_diagnostic(returncode, stderr, credentials):
    # Native AWS CLI startup and transport errors may not have an AWS service error code.
    for value in credentials:
        stderr = stderr.replace(value, "[redacted]")
    stderr = re.sub(r"\b(?:ASIA|AKIA)[A-Z0-9]{16}\b", "[redacted]", stderr)
    if "Could not determine home directory" in stderr:
        return None, "AWS CLI could not determine the Windows user home directory before contacting AWS"
    match = re.search(r"An error occurred \(([\w.-]{1,80})\)", stderr)
    if match:
        return match.group(1), None
    for pattern, detail in (
        (r"ssl validation failed|certificate verify failed", "TLS certificate validation failed"),
        (r"failed to connect to proxy|proxyconnectionerror", "AWS CLI could not connect through its proxy"),
        (r"could not connect to the endpoint|endpointconnectionerror", "AWS endpoint connection failed"),
        (r"read timeout|connect timeout|timed out", "AWS endpoint connection timed out"),
        (r"unable to locate credentials|partial credentials", "AWS CLI did not load the three temporary credentials"),
    ):
        if re.search(pattern, stderr, re.IGNORECASE):
            return None, detail
    for line in reversed(stderr.splitlines()):
        match = re.match(r"(?:aws: \[ERROR\]:|(?:RuntimeError|OSError|ImportError|ValueError):)\s*(.+)", line.strip())
        if match:
            return None, f"AWS CLI exit {returncode}: {match.group(1)[:240]}"
    return None, f"AWS CLI exited with code {returncode} without a recognized service, startup, or connection error"


class Aws:
    def __init__(self, credentials):
        self.exe = shutil.which("aws")
        if not self.exe:
            raise EvidenceError("AWS CLI v2 was not found on PATH.")
        runtime = {key: os.environ[key] for key in
                   ("SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PATH", "PATHEXT", "LANG",
                    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "HOME")
                   if key in os.environ}
        self.env = {
            **runtime, **credentials, "AWS_CONFIG_FILE": os.devnull, "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_EC2_METADATA_DISABLED": "true", "AWS_IGNORE_CONFIGURED_ENDPOINT_URLS": "true",
            "AWS_CLI_AUTO_PROMPT": "off", "AWS_CLI_TELEMETRY_DISABLED": "true",
            "AWS_MAX_ATTEMPTS": "2", "AWS_STS_REGIONAL_ENDPOINTS": "regional",
        }

    def __call__(self, *args):
        command = [self.exe, "--region", REGION, "--output", "json", "--no-cli-pager",
                   "--cli-connect-timeout", "6", "--cli-read-timeout", "10"]
        try:
            result = subprocess.run(command + list(args), capture_output=True, encoding="utf-8",
                                    errors="replace", timeout=30, check=False,
                                    env=self.env)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise EvidenceError(f"{' '.join(args[:2])}: AWS CLI unavailable or timed out.") from exc
        if result.returncode:
            code, detail = aws_cli_diagnostic(result.returncode, result.stderr, (self.env[key] for key in TEMP_CREDENTIALS))
            raise AwsRequestError(" ".join(args[:2]), code, detail)
        try:
            return json.loads(result.stdout)
        except ValueError as exc:
            raise EvidenceError(f"{' '.join(args[:2])}: invalid AWS JSON response.") from exc


def read_credentials(stream):
    assignments = []
    fragments = []
    quote = None
    while len(assignments) < len(TEMP_CREDENTIALS):
        line = stream.readline()
        if not line:
            raise EOFError
        line = line.strip().removeprefix("\ufeff").strip()
        if not line:
            continue
        if quote:
            fragments.append(line)
            if quote in line:
                assignments.append("\n".join(fragments))
                fragments = []
                quote = None
            continue

        # A terminal may deliver a quoted value across multiple physical lines.
        start = CREDENTIAL_START.match(line)
        if start and start[2] not in line[start.end():]:
            fragments = [line]
            quote = start[2]
        else:
            assignments.append(line)

    credentials = {}
    for assignment in assignments:
        match = CREDENTIAL_ASSIGNMENT.fullmatch(assignment)
        if not match:
            raise ValueError
        key, _, value = match.groups()
        key = key.upper()
        value = "".join(value.split())
        if key not in TEMP_CREDENTIALS or key in credentials or not value:
            raise ValueError
        credentials[key] = value
    return credentials


def authenticate(aws_factory=Aws):
    while True:
        print("Paste the three AWS Sandbox PowerShell credential lines together, then press Enter if needed.", flush=True)
        try:
            credentials = read_credentials(sys.stdin)
        except EOFError:
            raise EvidenceError("Credential input ended before all three lines were received.") from None
        except ValueError:
            print('Expected one $Env:NAME="value" assignment for each of the three AWS credential fields. Paste a new block.', flush=True)
            continue

        aws = aws_factory(credentials)
        try:
            identity = aws("sts", "get-caller-identity")
        except AwsRequestError as exc:
            if exc.code not in RETRYABLE_CREDENTIAL_ERRORS:
                raise
            print(f"STS rejected the temporary credentials ({exc.code}). Paste a fresh block.", flush=True)
            continue
        if identity.get("Account") != ACCOUNT:
            print(f"STS authenticated an identity outside CS2 Sandbox account {ACCOUNT}. Paste a fresh block.", flush=True)
            continue
        return aws
