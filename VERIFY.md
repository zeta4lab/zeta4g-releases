# Verify a Zeta4G release

For **v1.0.0**, use the **v2** public key. Run both steps in the same Bash
session from the root of a trusted, up-to-date checkout of
[`zeta4lab/zeta4g-releases` on `main`](https://github.com/zeta4lab/zeta4g-releases/tree/main).
Older tags may contain outdated instructions.

| Release | Trusted public key |
| --- | --- |
| v0.29.0 and v0.30.0 | [production-release-signing-v1.pub](production-release-signing-v1.pub) |
| v0.33.0 onward, including v1.0.0 | [production-release-signing-v2.pub](production-release-signing-v2.pub) |

The release also includes a copy of its public key. Keep the trusted checkout
separate from the download so that the check can detect a substituted key.
If the key is unfamiliar or verification fails, stop and follow the
[security guidance](SECURITY.md).

## 1. Download all assets

You need an authenticated GitHub CLI, OpenSSL and Python 3.9 or later.
Set `tag` to the exact release you intend to install. Download into a new
directory and continue only if the command succeeds.

```bash
tag=v1.0.0
assets=$(mktemp -d) &&
  gh release download "$tag" --repo zeta4lab/zeta4g-releases --dir "$assets"
```

## 2. Verify the signature and every file

This check selects the key from the requested tag and verifies the manifest
signature before reading the file list. It then checks the release identity,
the key fingerprint and each file's name, size and SHA-256 digest.

```bash
python3 -I - "$tag" "$assets" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

def require(ok, reason):
    if not ok:
        raise SystemExit("Verification failed: " + reason)

tag, directory = sys.argv[1:]
require(re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag), "invalid tag")
if tag in {"v0.29.0", "v0.30.0"}:
    version = "v1"
else:
    require(tuple(map(int, tag[1:].split("."))) >= (0, 33, 0), "unknown release")
    version = "v2"

key = Path(f"production-release-signing-{version}.pub")
require(key.is_file() and not key.is_symlink(), "missing trusted key " + key.name)
root = Path(directory)
require(directory and root.is_dir() and not root.is_symlink(), "invalid download directory")
require(root.resolve() != Path.cwd(), "download into a separate directory")
for path in root.iterdir():
    require(path.is_file() and not path.is_symlink(), "unexpected file type")

manifest = root / "release-manifest.json"
signature = root / "release-manifest.signature"
expected = {manifest.name, signature.name, key.name}
require(all((root / name).is_file() for name in expected), "missing manifest, signature or key")
raw = manifest.read_bytes()
result = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(key),
                         "-signature", str(signature)], input=raw)
require(result.returncode == 0, "invalid manifest signature")

data = json.loads(raw)
require(data["product_id"] == "zeta4g" and data["release_id"] == tag, "wrong release")
require(data["public_repository"] == "zeta4lab/zeta4g-releases", "wrong repository")
signing = data["signing"]
require(signing["algorithm"] == "ecdsa-p256-sha256", "unexpected algorithm")
require(signing["key_id"] == f"zeta4lab-production-release-{version}", "wrong key ID")
public = key.read_bytes()
require(hashlib.sha256(public).hexdigest() == signing["public_key_sha256"], "wrong fingerprint")
require((root / key.name).read_bytes() == public, "different published key")

require(data["assets"], "empty asset list")
for item in data["assets"]:
    name = item["filename"]
    require(re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", name) and name not in expected,
            "invalid or duplicate filename")
    expected.add(name)
    path = root / name
    require(path.is_file() and path.stat().st_size == item["size"], "missing or wrong size: " + name)
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    require(digest.hexdigest() == item["sha256"], "wrong SHA-256: " + name)

require({p.name for p in root.iterdir()} == expected, "unexpected files")
print(f"Verified {tag} and all {len(expected)} files in {root}")
PY
```

Install only after the **final line** confirms the requested tag and file
count. For v1.0.0, expect `Verified v1.0.0 and all 21 files` followed by the
download directory. OpenSSL's earlier `Verified OK` covers only the manifest
signature. Verification grants no license to run the software.
