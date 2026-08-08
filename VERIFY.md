# Verify a release

Download every asset for one release into a new directory. Verify the manifest
signature with the public key committed to this repository:

```bash
openssl dgst -sha256 \
  -verify production-release-signing-v1.pub \
  -signature release-manifest.signature \
  release-manifest.json
```

Then compare each manifest asset with the downloaded file:

```bash
jq -r '.assets[] | [.sha256, .filename] | @tsv' release-manifest.json |
while IFS=$'\t' read -r digest filename; do
  test "$(sha256sum "$filename" | cut -d ' ' -f 1)" = "$digest" || exit 1
done
```

Do not install an archive when the signature, filename, size, or SHA-256 differs.
The signature authenticates the release bytes; it does not grant a license.
