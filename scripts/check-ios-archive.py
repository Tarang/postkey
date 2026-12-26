#!/usr/bin/env python3
"""Verify a signed iOS archive against the intended public release settings."""
import argparse
import json
import os
import plistlib
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check(condition, message):
    if not condition:
        raise SystemExit(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    parser.add_argument("--bundle-id", required=True)
    parser.add_argument("--build", required=True)
    args = parser.parse_args()
    app = args.archive / "Products/Applications/Postkey.app"
    check(app.is_dir(), "Archive does not contain Postkey.app")
    subprocess.run(["codesign", "--verify", "--deep", "--strict", str(app)], check=True)
    info = plistlib.loads((app / "Info.plist").read_bytes())
    host = os.environ.get("POSTKEY_HOST", "")
    pin = os.environ.get("POSTKEY_WORKER_FINGERPRINT", "")
    check(re.fullmatch(r"[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", host),
          "Set POSTKEY_HOST to the expected public Worker hostname")
    check(re.fullmatch(r"[A-Za-z0-9_-]{43}", pin),
          "Set POSTKEY_WORKER_FINGERPRINT to the expected public Worker fingerprint")
    for key, expected in (
        ("CFBundleIdentifier", args.bundle_id),
        ("CFBundleVersion", args.build),
        ("PostkeyHost", host),
        ("PostkeyWorkerFingerprint", pin),
    ):
        check(info.get(key) == expected, f"Unexpected archived {key}")
    ats = info.get("NSAppTransportSecurity", {})
    check(not ats.get("NSAllowsLocalNetworking") and not ats.get("NSAllowsArbitraryLoads"),
          "Archive has simulator or unrestricted transport settings")

    chain = os.environ.get("POSTKEY_LEDGER_CHAIN_ID", "")
    factory = os.environ.get("POSTKEY_ACCOUNT_FACTORY_V2_ADDRESS", "")
    if chain or factory:
        check(chain in ("8453", "42161", "84532", "421614"), "Missing or unsupported Ledger network")
        check(re.fullmatch(r"0x[0-9a-fA-F]{40}", factory) and int(factory, 16) != 0,
              "Missing or invalid Ledger factory address")
    check(info.get("PostkeyLedgerChainID", "") == chain and
          info.get("PostkeyLedgerFactory", "").lower() == factory.lower(),
          "Ledger settings differ from the intended release")
    manifest = json.loads((ROOT / "contracts/abi/postkey-contracts.v2.json").read_text())
    v1 = "PostkeySmartAccountCreationCode.hex"
    check((app / v1).read_bytes() == (ROOT / "apps/ios/Resources" / v1).read_bytes(),
          "Archived original account code differs from the release")
    check((app / "PostkeySmartAccountV2.hex").read_text().strip() ==
          manifest["contracts"]["PostkeySmartAccount"]["creationCode"],
          "Archived Ledger account code differs from the release")
    mode = f"configured for chain {chain}" if chain else "disabled"
    print(f"Verified archive build {args.build}, Worker identity and both account artifacts. Ledger {mode}.")


if __name__ == "__main__":
    main()
