#!/usr/bin/env bash
#
# k8s-manifests.test.sh — validate the Kubernetes manifests, their images,
# environment variables, the example secret and the hub replica count.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/../.." && pwd)"

python3 - "$REPO_DIR" <<'PY'
import glob
import os
import re
import sys

import yaml

repo = sys.argv[1]
k8s_dir = os.path.join(repo, "deploy", "k8s")
hub_config_path = os.path.join(repo, "hub-rs", "src", "config.rs")
mcp_config_path = os.path.join(repo, "mcp-rs", "src", "config.rs")


def read(path):
    with open(path, encoding="utf-8") as handle:
        return handle.read()


errors = []
manifest_files = sorted(glob.glob(os.path.join(k8s_dir, "*.yaml")))
if not manifest_files:
    print(f"FAIL: no Kubernetes manifests found in {k8s_dir}", file=sys.stderr)
    raise SystemExit(1)

hub_source = read(hub_config_path)
mcp_source = read(mcp_config_path)

# Every HUGINN_ variable named anywhere in the manifests must be a real setting
# read by the hub or the MCP server.
config_sources = hub_source + "\n" + mcp_source
all_documents = []
all_text = []
for path in manifest_files:
    rel = os.path.relpath(path, repo)
    text = read(path)
    all_text.append((rel, text))
    try:
        docs = list(yaml.safe_load_all(text))
    except yaml.YAMLError as exc:
        errors.append(f"{rel}: invalid YAML: {exc}")
        continue
    for doc in docs:
        if doc is not None:
            all_documents.append((rel, doc))

for rel, text in all_text:
    for name in sorted(set(re.findall(r"\bHUGINN_[A-Z0-9_]+\b", text))):
        if name not in config_sources:
            errors.append(
                f"{rel}: {name} is not read by hub-rs/src/config.rs or mcp-rs/src/config.rs"
            )

# Every container in every workload must declare an image.
for rel, doc in all_documents:
    if not isinstance(doc, dict) or doc.get("kind") != "Deployment":
        continue
    metadata = doc.get("metadata") or {}
    name = metadata.get("name", "<unnamed>")
    pod_spec = ((doc.get("spec") or {}).get("template") or {}).get("spec") or {}
    containers = pod_spec.get("containers")
    if not isinstance(containers, list) or not containers:
        errors.append(f"{rel}: deployment {name} has no containers")
        continue
    for field in ("initContainers", "containers"):
        for index, container in enumerate(pod_spec.get(field) or []):
            if not isinstance(container, dict):
                errors.append(f"{rel}: deployment {name} {field}[{index}] is not a mapping")
                continue
            image = container.get("image")
            if not isinstance(image, str) or not image.strip():
                container_name = container.get("name", f"{field}[{index}]")
                errors.append(
                    f"{rel}: deployment {name} container {container_name} has no image"
                )

def rust_function_body(source, signature):
    """Return the source from `signature` through its matching closing brace."""
    start = source.index(signature)
    index = source.index("{", start)
    depth = 0
    in_string = False
    in_char = False
    in_line_comment = False
    in_block_comment = False
    i = index
    while i < len(source):
        ch = source[i]
        nxt = source[i + 1] if i + 1 < len(source) else ""
        if in_line_comment:
            if ch == "\n":
                in_line_comment = False
        elif in_block_comment:
            if ch == "*" and nxt == "/":
                in_block_comment = False
                i += 1
        elif in_string:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_string = False
        elif in_char:
            if ch == "\\":
                i += 1
            elif ch == "'":
                in_char = False
        elif ch == "/" and nxt == "/":
            in_line_comment = True
            i += 1
        elif ch == "/" and nxt == "*":
            in_block_comment = True
            i += 1
        elif ch == '"':
            in_string = True
        elif ch == "'":
            in_char = True
        elif ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return source[start : i + 1]
        i += 1
    raise ValueError(f"unbalanced braces in {signature!r}")


# The example Secret must provide every key validate_for_prod requires, and
# the four secret keys must use distinct example values.
validate_block = rust_function_body(hub_source, "pub fn validate_for_prod")
required_keys = sorted(set(re.findall(r"HUGINN_[A-Z0-9_]+", validate_block)))
if not required_keys:
    errors.append("could not extract required secret keys from validate_for_prod")

secrets = [
    (rel, doc)
    for rel, doc in all_documents
    if isinstance(doc, dict)
    and doc.get("kind") == "Secret"
    and (doc.get("metadata") or {}).get("name") == "huginn-secrets"
]
if len(secrets) != 1:
    errors.append(f"expected one huginn-secrets Secret, found {len(secrets)}")
else:
    rel, secret = secrets[0]
    string_data = secret.get("stringData") or {}
    data = secret.get("data") or {}
    present = set(string_data) | set(data)
    missing = [key for key in required_keys if key not in present]
    if missing:
        errors.append(
            f"{rel}: huginn-secrets is missing keys required by validate_for_prod: "
            + ", ".join(missing)
        )
    four_keys = [
        "HUGINN_JWT_SECRET",
        "HUGINN_SECRET_HASH_KEY",
        "HUGINN_MCP_SERVICE_TOKEN",
        "HUGINN_MFA_ENCRYPTION_KEY",
    ]
    values = [string_data.get(key) for key in four_keys if key in string_data]
    if len(values) == len(four_keys) and len(set(values)) != len(four_keys):
        errors.append(
            f"{rel}: the four secret keys must have different example values"
        )

# The hub keeps rate limits, task events and SSE streams in memory, so it must
# run as a single replica.
hubs = [
    (rel, doc)
    for rel, doc in all_documents
    if isinstance(doc, dict)
    and doc.get("kind") == "Deployment"
    and (doc.get("metadata") or {}).get("name") == "huginn-hub"
]
if len(hubs) != 1:
    errors.append(f"expected one huginn-hub Deployment, found {len(hubs)}")
else:
    rel, hub = hubs[0]
    replicas = (hub.get("spec") or {}).get("replicas", 1)
    if replicas != 1:
        errors.append(f"{rel}: huginn-hub must have replicas: 1, found {replicas!r}")

if errors:
    for error in errors:
        print(f"FAIL: {error}", file=sys.stderr)
    raise SystemExit(1)

print(f"PASS: {len(manifest_files)} Kubernetes manifests are valid YAML")
print("PASS: every container declares an image")
print("PASS: every HUGINN_ variable is read by the hub or the MCP server")
print("PASS: huginn-secrets provides every key required by validate_for_prod")
print("PASS: huginn-hub runs a single replica")
PY
