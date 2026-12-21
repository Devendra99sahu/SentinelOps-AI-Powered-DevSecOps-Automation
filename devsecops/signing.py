"""Stage: build a reproducible artifact, sign it, attest its SBOM, verify.

CI signs the *container image* with Sigstore Cosign (keyless, GitHub OIDC) -
see .github/workflows/devsecops.yml. Locally we sign the release tarball with
an Ed25519 key (a key type Cosign also supports) so the demo runs offline with
no extra tools. The signed payload is an in-toto Statement binding the
artifact digest to the SBOM digest (an SBOM attestation), mirroring what
`cosign attest --type cyclonedx` produces for the image in CI.
"""
from __future__ import annotations

import base64
import gzip
import io
import json
import tarfile
from pathlib import Path

from .common import DIST, REPORTS, ROOT, log, now_iso, sha256_file, write_json

KEY_DIR = ROOT / ".keys"
PRIV = KEY_DIR / "signing.key.pem"
PUB = KEY_DIR / "signing.pub.pem"
ARTIFACT_FILES = ["app", "requirements.txt", "Dockerfile"]


def build_artifact(version: str = "1.0.0", out: Path | None = None) -> Path:
    """Reproducible tar.gz: sorted entries, zeroed mtimes/owners -> same input, same digest."""
    out = out or DIST / f"shoplite-{version}.tar.gz"
    out.parent.mkdir(parents=True, exist_ok=True)
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tar:
        paths = []
        for item in ARTIFACT_FILES:
            p = ROOT / item
            paths += sorted(x for x in p.rglob("*") if x.is_file()
                            and not {"__pycache__", "tests"} & set(x.relative_to(ROOT).parts)) if p.is_dir() else [p]
        for p in sorted(paths):
            info = tar.gettarinfo(str(p), arcname=str(p.relative_to(ROOT)).replace("\\", "/"))
            info.mtime, info.uid, info.gid, info.uname, info.gname = 0, 0, 0, "", ""
            info.mode = 0o644
            with open(p, "rb") as fh:
                tar.addfile(info, fh)
    with open(out, "wb") as fh, gzip.GzipFile(fileobj=fh, mode="wb", mtime=0, filename="") as gz:
        gz.write(buf.getvalue())
    return out


def _load_or_create_key():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    if PRIV.exists():
        return serialization.load_pem_private_key(PRIV.read_bytes(), password=None)
    KEY_DIR.mkdir(exist_ok=True)
    key = Ed25519PrivateKey.generate()
    PRIV.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    PUB.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo))
    log("SIGN", f"generated new local signing key in {KEY_DIR.name}/ (git-ignored)")
    return key


def statement_for(artifact: Path, sbom: Path | None) -> dict:
    """in-toto v1 Statement: subject = artifact, predicate = SBOM reference."""
    return {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": artifact.name, "digest": {"sha256": sha256_file(artifact)}}],
        "predicateType": "https://cyclonedx.org/bom",
        "predicate": {"sbom": {"name": sbom.name, "digest": {"sha256": sha256_file(sbom)}} if sbom else None,
                      "builder": "devsecops-local", "signed_at": now_iso()},
    }


def sign(artifact: Path, sbom: Path | None = None, private_key=None) -> Path:
    key = private_key or _load_or_create_key()
    stmt = statement_for(artifact, sbom)
    payload = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode()
    sig = key.sign(payload)
    from cryptography.hazmat.primitives import serialization

    bundle = {
        "mediaType": "application/vnd.devsecops.bundle+json",
        "payloadType": "application/vnd.in-toto+json",
        "payload": base64.b64encode(payload).decode(),
        "signature": base64.b64encode(sig).decode(),
        "algorithm": "ed25519",
        "publicKey": key.public_key().public_bytes(serialization.Encoding.PEM,
                                                   serialization.PublicFormat.SubjectPublicKeyInfo).decode(),
    }
    out = artifact.with_name(artifact.name + ".bundle.json")
    out.write_text(json.dumps(bundle, indent=2), encoding="utf-8")
    return out


def verify(artifact: Path, bundle_path: Path, trusted_pub: Path = PUB, sbom: Path | None = None) -> dict:
    """Checks: (1) signature valid, (2) signer key == trusted key,
    (3) artifact digest matches signed subject, (4) SBOM digest matches attestation."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization

    res = {"artifact": artifact.name, "signature_valid": False, "trusted_signer": False,
           "digest_match": False, "sbom_match": None, "errors": []}
    if not bundle_path.exists():
        res["errors"].append("no signature bundle found (unsigned artifact)")
        return res
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    payload = base64.b64decode(bundle["payload"])
    signer = serialization.load_pem_public_key(bundle["publicKey"].encode())
    try:
        signer.verify(base64.b64decode(bundle["signature"]), payload)
        res["signature_valid"] = True
    except InvalidSignature:
        res["errors"].append("signature does not match payload")
    if trusted_pub.exists():
        res["trusted_signer"] = bundle["publicKey"].strip() == trusted_pub.read_text().strip()
        if not res["trusted_signer"]:
            res["errors"].append("signed by an UNTRUSTED key")
    stmt = json.loads(payload)
    actual = sha256_file(artifact)
    res["digest_match"] = stmt["subject"][0]["digest"]["sha256"] == actual
    if not res["digest_match"]:
        res["errors"].append(f"artifact digest {actual[:12]}… != signed digest "
                             f"{stmt['subject'][0]['digest']['sha256'][:12]}… (tampered)")
    if sbom is not None and stmt["predicate"].get("sbom"):
        res["sbom_match"] = stmt["predicate"]["sbom"]["digest"]["sha256"] == sha256_file(sbom)
        if not res["sbom_match"]:
            res["errors"].append("SBOM differs from the attested SBOM")
    res["verified"] = (res["signature_valid"] and res["trusted_signer"] and res["digest_match"]
                       and res["sbom_match"] is not False)
    res["signed_digest"] = stmt["subject"][0]["digest"]["sha256"]
    return res


def run_sign_and_verify(version: str = "1.0.0") -> dict:
    sbom = REPORTS / "sbom.cdx.json"
    artifact = build_artifact(version)
    bundle = sign(artifact, sbom if sbom.exists() else None)
    result = verify(artifact, bundle, sbom=sbom if sbom.exists() else None)
    result.update({"artifact_path": str(artifact.relative_to(ROOT)), "bundle_path": str(bundle.relative_to(ROOT)),
                   "method": "ed25519 in-toto bundle (local) / cosign keyless (CI)"})
    write_json("signature.json", result)
    log("SIGN", f"{artifact.name} sha256={result['signed_digest'][:16]}… verified={result['verified']}")
    return result


def write_cosign_evidence(image: str, digest: str, verified: bool, attested: bool) -> dict:
    """Used in CI: turn `cosign verify` / `cosign verify-attestation` results for the
    pushed container image into the same evidence format the policy gate reads."""
    result = {
        "artifact": f"{image}@{digest}",
        "artifact_path": f"{image}@{digest}",
        "signed_digest": digest.replace("sha256:", ""),
        "signature_valid": verified,
        "trusted_signer": verified,  # cosign verify pins issuer + workflow identity
        "digest_match": verified,    # verification is performed by digest
        "sbom_match": attested,
        "verified": verified and attested,
        "errors": [] if verified and attested else
                  [m for m, bad in (("cosign verify failed", not verified),
                                    ("SBOM attestation missing/invalid", not attested)) if bad],
        "method": "cosign keyless (GitHub OIDC -> Fulcio cert, Rekor transparency log)",
    }
    write_json("signature.json", result)
    log("SIGN", f"cosign evidence for {image}@{digest[:19]}… verified={verified} attested={attested}")
    return result
