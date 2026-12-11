#!/usr/bin/env python3
# mock_cloud.py - stand-in for the aws, az and curl commands in elliva_tde tests.
# Invoked through symlinks named aws / az / curl. State lives in $MOCK_CLOUD_DIR.
# Creating $MOCK_CLOUD_DIR/down makes every call fail (cloud unreachable).
import base64, hashlib, json, os, sys

state = os.environ.get("MOCK_CLOUD_DIR", "/tmp/mock_cloud")
os.makedirs(state, exist_ok=True)
tool = os.path.basename(sys.argv[0])
args = sys.argv[1:]

def fail(msg, code=255):
    sys.stderr.write(msg + "\n"); sys.exit(code)

if os.path.exists(os.path.join(state, "down")):
    fail("mock_cloud: could not connect to endpoint")

def opt(name, default=None):
    return args[args.index(name) + 1] if name in args else default

def stream(keystr, n):
    out = b""; i = 0
    while len(out) < n:
        out += hashlib.sha256(b"mock-kms-secret|" + keystr.encode() + b"|%d" % i).digest(); i += 1
    return out[:n]

def wrap(keyid, ctx, pt):
    tag = hashlib.sha256((keyid + "|" + ctx).encode() + pt).digest()[:8]
    ct = bytes(a ^ b for a, b in zip(pt, stream(keyid, len(pt))))
    return b"MK" + hashlib.sha256(keyid.encode()).digest()[:4] + tag + ct

def unwrap(keyid, ctx, blob):
    if blob[:2] != b"MK" or blob[2:6] != hashlib.sha256(keyid.encode()).digest()[:4]:
        fail("InvalidCiphertextException: wrong key", 254)
    pt = bytes(a ^ b for a, b in zip(blob[14:], stream(keyid, len(blob) - 14)))
    if hashlib.sha256((keyid + "|" + ctx).encode() + pt).digest()[:8] != blob[6:14]:
        fail("InvalidCiphertextException: encryption context mismatch", 254)
    return pt

def log(line):
    with open(os.path.join(state, "calls.log"), "a") as f:
        f.write(tool + " " + line + "\n")

if tool == "aws":
    svc, op = args[0], args[1]
    log(f"{svc} {op}")
    if svc == "kms":
        keyid = opt("--key-id"); ctx = opt("--encryption-context", "")
        if op == "encrypt":
            pt = sys.stdin.buffer.read()
            print(base64.b64encode(wrap(keyid, ctx, pt)).decode())
        elif op == "decrypt":
            blob = sys.stdin.buffer.read()
            print(base64.b64encode(unwrap(keyid, ctx, blob)).decode())
        else:
            fail("unsupported")
    elif svc == "secretsmanager":
        d = os.path.join(state, "secrets"); os.makedirs(d, exist_ok=True)
        if op == "create-secret":
            name = opt("--name"); p = os.path.join(d, name.replace("/", "%"))
            if os.path.exists(p): fail("ResourceExistsException", 254)
            open(p, "w").write(sys.stdin.read())
        else:
            p = os.path.join(d, opt("--secret-id").replace("/", "%"))
            if not os.path.exists(p): fail("An error occurred (ResourceNotFoundException)", 254)
            if op == "get-secret-value": print(open(p).read())
    else:
        fail("unsupported")
elif tool == "az":
    log(" ".join(args[:3]))
    if args[:2] == ["account", "show"]:
        print("{}")
    elif args[:2] == ["account", "get-access-token"]:
        print("mock-token-" + opt("--resource", ""))
    elif args[:2] == ["keyvault", "secret"]:
        d = os.path.join(state, "kvsecrets"); os.makedirs(d, exist_ok=True)
        p = os.path.join(d, opt("--vault-name") + "_" + opt("--name"))
        if args[2] == "set":
            open(p, "w").write(sys.stdin.read())
        elif args[2] == "show":
            if not os.path.exists(p): fail("(SecretNotFound) A secret with name was not found", 3)
            if opt("--query") == "value": print(open(p).read())
    else:
        fail("unsupported")
elif tool == "curl":
    url = [a for a in args if a.startswith("https://")][0].split("?")[0]
    log(url)
    hdr = ""
    for i, a in enumerate(args):
        if a == "-H" and args[i + 1].startswith("@"):
            hdr += open(args[i + 1][1:]).read()
    if "Authorization: Bearer mock-token-" not in hdr: fail("401 unauthorized", 22)
    body = json.loads(sys.stdin.read())
    parts = url.split("/")              # https: '' host keys name [version] op
    host, name, op = parts[2], parts[4], parts[-1]
    version = parts[5] if len(parts) == 7 else "v1"
    keyid = f"{host}/{name}/{version}"
    raw = base64.urlsafe_b64decode(body["value"] + "=" * (-len(body["value"]) % 4))
    if op == "wrapkey":
        val = wrap(keyid, body["alg"], raw)
        print(json.dumps({"kid": f"https://{host}/keys/{name}/{version}", "value": base64.urlsafe_b64encode(val).decode().rstrip("=")}))
    elif op == "unwrapkey":
        val = unwrap(keyid, body["alg"], raw)
        print(json.dumps({"kid": f"https://{host}/keys/{name}/{version}", "value": base64.urlsafe_b64encode(val).decode().rstrip("=")}))
    else:
        fail("unsupported", 22)
