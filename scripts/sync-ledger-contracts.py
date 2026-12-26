#!/usr/bin/env python3
"""Generate (or verify) the v2 manifest and iOS pins after forge build."""
import argparse
import json
import subprocess
from pathlib import Path

root = Path(__file__).resolve().parents[1]
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--check", action="store_true")
check = parser.parse_args().check


def sync(relative, text):
    path = root / relative
    if check:
        if not path.exists() or path.read_text() != text:
            raise SystemExit(f"Stale {relative}. Run scripts/sync-ledger-contracts.py after forge build.")
    else:
        path.write_text(text)


contracts = {}
for name in ("PostkeySmartAccount", "PostkeyAccountFactory"):
    v2 = name + "V2"
    out = json.loads((root / f"contracts/out/{v2}.sol/{v2}.json").read_text())
    code = out["bytecode"]["object"]
    if not code.startswith("0x") or not bytes.fromhex(code[2:]):
        raise ValueError(f"Missing bytecode for {v2}")
    contracts[name] = {
        "contractName": v2, "abi": out["abi"],
        "creationCode": code, "creationCodeHash": subprocess.check_output(["cast","keccak",code],text=True).strip()
    }
account = contracts["PostkeySmartAccount"]
sync("contracts/abi/postkey-contracts.v2.json", json.dumps({"version": 2, "contracts": contracts}, indent=2) + "\n")
sync("apps/ios/Resources/PostkeySmartAccountV2.hex", account["creationCode"] + "\n")
sync("apps/ios/Sources/Models/LedgerBytecode.swift", f"""// Generated from the v2 Foundry build by scripts/sync-ledger-contracts.py.
enum LedgerBytecode {{
    static let hash = "{account['creationCodeHash']}"
}}
""")
print("Ledger v2 creation code", account["creationCodeHash"])
