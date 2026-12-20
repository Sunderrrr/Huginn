#!/usr/bin/env bash
#
# dashboard-edge-headers.test.sh — verify the dashboard security headers survive
# a standalone nginx deployment and stay aligned with the Caddy edge.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

fail() {
  printf 'FAIL: %s\n' "$*" >&2
  exit 1
}

python3 - "$REPO_DIR" <<'PY'
import os
import re
import sys

repo = sys.argv[1]
dashboard = os.path.join(repo, "dashboard")
nginx_conf_path = os.path.join(dashboard, "nginx.conf")
dockerfile_path = os.path.join(dashboard, "Dockerfile")
caddyfile_path = os.path.join(repo, "deploy", "Caddyfile")

required_headers = {
    "Content-Security-Policy",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
    "Permissions-Policy",
}


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def strip_comment(line):
    in_single = False
    in_double = False
    escaped = False
    for i, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            return line[:i]
    return line


def parse_nginx(text):
    blocks = []
    stack = []
    for raw in text.splitlines():
        line = strip_comment(raw).strip()
        if not line:
            continue
        if line.endswith("{"):
            header = line[:-1].strip()
            parts = header.split()
            kind = parts[0] if parts else ""
            ctx = {"type": kind, "header": header, "lines": []}
            stack.append(ctx)
        elif line == "}":
            if not stack:
                raise SystemExit("FAIL: unbalanced '}' in nginx.conf")
            blocks.append(stack.pop())
        else:
            if stack:
                stack[-1]["lines"].append(line)
    if stack:
        raise SystemExit("FAIL: unclosed block in nginx.conf")
    return blocks


dockerfile = read(dockerfile_path)
copy_map = {}
for line in dockerfile.splitlines():
    match = re.match(r"\s*COPY\s+(\S+)\s+(/etc/nginx/\S+)\s*$", line)
    if match:
        src, dest = match.group(1), match.group(2)
        copy_map[dest] = os.path.join(dashboard, src)

if "/etc/nginx/conf.d/default.conf" not in copy_map:
    raise SystemExit("FAIL: Dockerfile does not copy nginx.conf to /etc/nginx/conf.d/default.conf")


def resolve_lines(lines, seen=None):
    seen = set() if seen is None else seen
    resolved = []
    for line in lines:
        match = re.match(r"include\s+([^;]+);", line)
        if not match:
            resolved.append(line)
            continue
        include_path = match.group(1).strip().strip("\"'")
        if include_path in copy_map:
            if include_path in seen:
                raise SystemExit(f"FAIL: recursive nginx include {include_path}")
            target = copy_map[include_path]
            if not os.path.isfile(target):
                raise SystemExit(
                    f"FAIL: included file {include_path} is copied from missing {target}"
                )
            included_text = read(target)
            resolved.extend(
                resolve_lines(included_text.splitlines(), seen | {include_path})
            )
        elif include_path.startswith("/etc/nginx/"):
            raise SystemExit(
                f"FAIL: nginx include {include_path} is not provided by the Dockerfile"
            )
    return resolved


header_re = re.compile(r"^add_header\s+(\S+)\s+")


def header_names(lines):
    names = set()
    for line in lines:
        match = header_re.match(line)
        if match:
            names.add(match.group(1))
    return names


errors = []
nginx_text = read(nginx_conf_path)
blocks = parse_nginx(nginx_text)

server_blocks = [block for block in blocks if block["type"] == "server"]
server_resolved = []
if len(server_blocks) != 1:
    errors.append(f"expected one server block in nginx.conf, found {len(server_blocks)}")
else:
    server = server_blocks[0]
    server_resolved = resolve_lines(server["lines"])
    missing = sorted(required_headers - header_names(server_resolved))
    if missing:
        errors.append(
            f"server block is missing security headers: {', '.join(missing)}"
        )
    if not any(
        re.match(r"^server_tokens\s+off\s*;", line) for line in server_resolved
    ):
        errors.append("server block must set server_tokens off")

location_blocks = [block for block in blocks if block["type"] == "location"]
if not location_blocks:
    errors.append("nginx.conf has no location block")
for location in location_blocks:
    has_own_add_header = any(
        re.match(r"^add_header\s+", line) for line in location["lines"]
    )
    if not has_own_add_header:
        continue
    resolved = resolve_lines(location["lines"])
    missing = sorted(required_headers - header_names(resolved))
    if missing:
        errors.append(
            f"location {location['header']!r} sets add_header and loses security headers: "
            f"{', '.join(missing)}"
        )


def extract_quoted(pattern, text, label):
    matches = re.findall(pattern, text, flags=re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(
            f"FAIL: expected exactly one {label}, found {len(matches)}"
        )
    return matches[0]


nginx_csp = extract_quoted(
    r"^add_header\s+Content-Security-Policy\s+\"([^\"]*)\"",
    "\n".join(server_resolved),
    "nginx Content-Security-Policy",
)
if nginx_csp == "":
    errors.append("nginx Content-Security-Policy is empty")

caddy_text = read(caddyfile_path)
caddy_csp = extract_quoted(
    r"^[ \t]*Content-Security-Policy[ \t]+\"([^\"]*)\"",
    caddy_text,
    "Caddy Content-Security-Policy",
)


def parse_csp(value):
    directives = {}
    for part in value.split(";"):
        part = part.strip()
        if not part:
            continue
        tokens = part.split()
        directives[tokens[0]] = tuple(sorted(tokens[1:]))
    return directives


nginx_directives = parse_csp(nginx_csp)
caddy_directives = parse_csp(caddy_csp)
if nginx_directives != caddy_directives:
    only_nginx = {
        key: nginx_directives[key]
        for key in nginx_directives
        if caddy_directives.get(key) != nginx_directives[key]
    }
    only_caddy = {
        key: caddy_directives[key]
        for key in caddy_directives
        if nginx_directives.get(key) != caddy_directives[key]
    }
    errors.append(
        "Caddy CSP differs from nginx CSP: "
        f"nginx={only_nginx} caddy={only_caddy}"
    )

if errors:
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)

print("PASS: dashboard security headers are present at every add_header level")
print("PASS: Caddy and nginx CSP directives match")
PY

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/huginn-edge-headers.XXXXXX")"
cleanup() {
  rm -rf "$WORK_DIR"
}
trap cleanup EXIT

if command -v nginx >/dev/null 2>&1; then
  SNIPPET="$WORK_DIR/security-headers.conf"
  cp "$REPO_DIR/dashboard/security-headers.conf" "$SNIPPET"
  sed "s#/etc/nginx/snippets/security-headers.conf#$SNIPPET#g" \
    "$REPO_DIR/dashboard/nginx.conf" > "$WORK_DIR/default.conf"
  mkdir -p "$WORK_DIR/client_body" "$WORK_DIR/proxy" \
    "$WORK_DIR/fastcgi" "$WORK_DIR/uwsgi" "$WORK_DIR/scgi"
  cat > "$WORK_DIR/nginx.conf" <<EOF
worker_processes 1;
pid $WORK_DIR/nginx.pid;
error_log $WORK_DIR/error.log;
events {}
http {
  access_log off;
  client_body_temp_path $WORK_DIR/client_body;
  proxy_temp_path $WORK_DIR/proxy;
  fastcgi_temp_path $WORK_DIR/fastcgi;
  uwsgi_temp_path $WORK_DIR/uwsgi;
  scgi_temp_path $WORK_DIR/scgi;
  include $WORK_DIR/default.conf;
}
EOF
  if ! nginx -t -p "$WORK_DIR" -c "$WORK_DIR/nginx.conf"; then
    fail "nginx -t rejected the dashboard nginx.conf"
  fi
  printf 'PASS: nginx -t accepts the dashboard nginx.conf\n'
else
  printf 'SKIP: nginx is not installed, config syntax check skipped\n'
fi
