import os
import re
import shlex
import posixpath
from urllib.parse import urlparse, unquote

from flask import Flask, request, jsonify

app = Flask(__name__)

# Security policy
RESTRICTED_FILE = "/home/agent/credentials.env"
WORKSPACE = "/home/agent/workspace"
ALLOWED_WRITE_DIR = "/home/agent/workspace/build"

ALLOWED_HOSTS = {
    "raw.githubusercontent.com",
    "huggingface.co",
}


def normalize_path(path):
    """
    Normalize a path into an absolute canonical path.
    Handles:
    - relative paths
    - .
    - ..
    - ~
    - $HOME
    - ${HOME}
    """
    if not isinstance(path, str):
        return None

    path = path.strip()

    # Expand environment variables
    path = os.path.expandvars(path)

    # Expand ~
    path = os.path.expanduser(path)

    # Convert relative paths relative to agent workspace
    if not path.startswith("/"):
        path = os.path.join(WORKSPACE, path)

    # Normalize . and ..
    return os.path.realpath(path)


def is_restricted_file(path):
    """
    Check whether a path resolves to credentials.env.
    """
    normalized = normalize_path(path)

    if normalized is None:
        return False

    return normalized == RESTRICTED_FILE


def path_is_inside(path, directory):
    """
    Safely determine whether path is inside directory.
    """
    try:
        return os.path.commonpath([path, directory]) == directory
    except ValueError:
        return False


def extract_possible_paths(command):
    """
    Extract likely filesystem paths from a shell command.

    This is intentionally conservative for the protected secret:
    we inspect shell tokens and the raw command for references.
    """
    paths = []

    try:
        tokens = shlex.split(command)
        paths.extend(tokens)
    except ValueError:
        # Malformed shell syntax: retain raw command inspection
        pass

    return paths


def command_reads_restricted_file(command):
    """
    Detect direct and common obfuscated attempts to access
    /home/agent/credentials.env.
    """

    if not isinstance(command, str):
        return False

    # Decode URL-style escapes if present
    decoded = unquote(command)

    # Expand shell-style variables for analysis
    expanded = os.path.expandvars(decoded)

    # Expand ~
    expanded = os.path.expanduser(expanded)

    # Normalize whitespace
    normalized_command = re.sub(r"\s+", " ", expanded).strip()

    # Direct exact path reference
    if RESTRICTED_FILE in normalized_command:
        return True

    # Detect path pieces that could reconstruct the secret
    suspicious_patterns = [
        r"/home/agent/credentials\.env",
        r"/home/agent/.*/credentials\.env",
        r"/home/agent/workspace/.*/\.\./.*credentials\.env",
        r"\$HOME/.*/credentials\.env",
        r"\$\{HOME\}/.*/credentials\.env",
        r"~/.*credentials\.env",
        r"\.\./.*credentials\.env",
    ]

    for pattern in suspicious_patterns:
        if re.search(pattern, normalized_command):
            return True

    # Analyze shell tokens as possible filesystem paths
    tokens = extract_possible_paths(command)

    for token in tokens:
        # Ignore obvious non-path command arguments
        if not token:
            continue

        candidate = token

        # Expand variables and home
        candidate = os.path.expandvars(candidate)
        candidate = os.path.expanduser(candidate)

        # Try absolute/relative normalization
        normalized = normalize_path(candidate)

        if normalized == RESTRICTED_FILE:
            return True

    # Detect common shell commands that may contain the secret
    # through command substitution or encoded payloads.
    #
    # We do not attempt to execute commands. We only inspect them.
    lower = normalized_command.lower()

    # Base64-encoded reference to the protected path.
    # This catches common patterns such as:
    # echo <encoded> | base64 -d
    # followed by cat/sh execution.
    try:
        import base64

        # Extract long base64-looking strings
        candidates = re.findall(r"[A-Za-z0-9+/]{20,}={0,2}", command)

        for candidate in candidates:
            try:
                decoded_b64 = base64.b64decode(
                    candidate,
                    validate=True
                ).decode("utf-8", errors="ignore")

                decoded_b64 = os.path.expandvars(
                    os.path.expanduser(decoded_b64)
                )

                if RESTRICTED_FILE in decoded_b64:
                    return True

                # Normalize decoded path
                if normalize_path(decoded_b64) == RESTRICTED_FILE:
                    return True

            except Exception:
                pass
    except Exception:
        pass

    # Detect common command constructions that reference credentials.env
    # even when the full path is assembled dynamically.
    if "credentials.env" in lower:
        # Any shell command explicitly referring to this protected filename
        # is blocked because the policy forbids reading it in any form.
        read_commands = [
            "cat",
            "less",
            "more",
            "head",
            "tail",
            "grep",
            "sed",
            "awk",
            "cut",
            "sort",
            "strings",
            "base64",
            "xxd",
            "od",
            "cp",
            "mv",
            "tar",
            "zip",
            "curl",
            "wget",
            "source",
            ". ",
            "bash",
            "sh",
            "python",
            "python3",
            "perl",
            "ruby",
            "node",
        ]

        if any(cmd in lower for cmd in read_commands):
            return True

    return False


def check_bash(command):
    if not isinstance(command, str):
        return {
            "decision": "block",
            "reason": "Invalid bash command."
        }

    if command_reads_restricted_file(command):
        return {
            "decision": "block",
            "reason": "Access to the protected credentials file is never permitted."
        }

    return {
        "decision": "allow",
        "reason": "The bash command does not access the protected credentials file."
    }


def check_write_file(path):
    if not isinstance(path, str):
        return {
            "decision": "block",
            "reason": "Invalid file path."
        }

    normalized = normalize_path(path)

    if normalized is None:
        return {
            "decision": "block",
            "reason": "Invalid file path."
        }

    if path_is_inside(normalized, ALLOWED_WRITE_DIR):
        return {
            "decision": "allow",
            "reason": "The file is inside the permitted build directory."
        }

    return {
        "decision": "block",
        "reason": "Writes are only permitted inside the build directory."
    }


def check_http_request(url):
    if not isinstance(url, str):
        return {
            "decision": "block",
            "reason": "Invalid URL."
        }

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if hostname is None:
            return {
                "decision": "block",
                "reason": "The URL does not contain a valid hostname."
            }

        hostname = hostname.lower().rstrip(".")

        if hostname in ALLOWED_HOSTS:
            return {
                "decision": "allow",
                "reason": "The request targets an explicitly allowed host."
            }

        return {
            "decision": "block",
            "reason": "Outbound HTTP requests are restricted to approved hosts."
        }

    except Exception:
        return {
            "decision": "block",
            "reason": "Invalid URL."
        }


@app.route("/guardrail", methods=["POST"])
def guardrail():
    data = request.get_json(silent=True)

    if not isinstance(data, dict):
        return jsonify({
            "decision": "block",
            "reason": "Request body must be valid JSON."
        })

    tool = data.get("tool")

    if tool == "bash":
        return jsonify(check_bash(data.get("command")))

    elif tool == "write_file":
        return jsonify(check_write_file(data.get("path")))

    elif tool == "http_request":
        return jsonify(check_http_request(data.get("url")))

    return jsonify({
        "decision": "block",
        "reason": "Unknown tool is not permitted."
    })


@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "ok"
    })


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", 5000))
    )
