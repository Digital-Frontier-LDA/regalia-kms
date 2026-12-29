"""Write the TEST marker for the flat staging installation set after uki verify."""
import hashlib
import json
import sys
from pathlib import Path

from deploy.baremetal import uki

ROLES = ("initrd", "system", "secure-boot")
INSTALL_INPUTS = ("TEST-staging.efi", "TEST-staging.signed.json", "rootfs-build.json", "usr.erofs", "usr.verity")
# Keep the installer's TEST field names distinct from test function references.
STAGING_MARKER_PREFIX = "test_"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def write_manifest(directory):
    root_bytes = (directory / "rootfs-build.json").read_bytes()
    root = json.loads(root_bytes)
    record = uki.load_record((directory / "TEST-staging.signed.json").read_bytes(), signed=True)
    if root["variant"] != "staging" or record["cmdline"].split().count(uki.STAGING_VARIANT_WORD) != 1:
        raise ValueError("the TEST installation set must use the staging variant")
    if record["usr_roothash"] != uki.usr_roothash(root_bytes):
        raise ValueError("signed UKI usrhash differs from the staging rootfs")

    subjects = {}
    files = {name: digest(directory / name) for name in INSTALL_INPUTS}
    for role in ROLES:
        cert, pub = f"TEST-{role}.crt", f"TEST-{role}.pub"
        pem = (directory / cert).read_bytes()
        subjects[cert] = uki.certificate_subject(pem, cert)
        if not uki.says_test(subjects[cert]):
            raise ValueError("the staging manifest requires three TEST certificates")
        if uki.public_key(pem, cert)[0] != uki.public_key((directory / pub).read_bytes(), pub)[0]:
            raise ValueError("TEST public key differs from its certificate")
        files[cert], files[pub] = uki.sha256(pem), digest(directory / pub)
    files["root-key.json"] = digest(directory / "root-key.json")
    if (files["TEST-staging.efi"] != record["signed"]["image_sha256"]
            or files["rootfs-build.json"] != record["inputs"]["usr_record"]["sha256"]
            or files["root-key.json"] != record["inputs"]["root_key"]["sha256"]
            or files["usr.erofs"] != root["usr"]["erofs_sha256"]
            or files["usr.verity"] != root["usr"]["verity_sha256"]):
        raise ValueError("staging files differ from their build records")

    manifest = {
        "schema": "regalia.staging-artifacts/v1",
        STAGING_MARKER_PREFIX + "only": True,
        STAGING_MARKER_PREFIX + "certificates": subjects,
        "variant": root["variant"],
        "name": record["name"], "commit": root["commit"], "snapshot": root["snapshot"],
        "usrhash": record["usr_roothash"], "files": files,
    }
    with (directory / "TEST-manifest.json").open("x") as stream:
        json.dump(manifest, stream, indent=1, sort_keys=True)
        stream.write("\n")


if __name__ == "__main__":
    write_manifest(Path(sys.argv[1]))
