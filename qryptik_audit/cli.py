import os, re, sys, json, time, base64, hashlib, argparse, subprocess
from pathlib import Path
import requests
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem, mldsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

API_BASE = os.environ.get("QRYPTIK_API_URL", "https://modal.run")

X25519_PUB_B64 = "O01yQoZApf1Z3fNSpOa8pHbS9IBWYunz4ybCYjHhXUQ="
MLKEM_PUB_B64 = "ioFY6zebWocmvVNxzFGOVHEmUvCRxzSrttlKrbRQRZKtHzyFHegdjGyBGUyQo3a0DYc9LjZfqZer8si34tcgt/Wa5xsbRMxD/rWRBhOw1uGnxDPGCTtW2Xs6xSl7ahtmsWyiXSOwC4jHB8UOjXZ6BhIfnQuC5EgmrfeXzGhjkTy4zSgbudPG+HWndWAXy+sLBVwjNulRTkBy75qiEDZnR0BoHaIh+URsv7qXybapG+CDIdh6pfE0HhuXmThFRSs76WNOersJY2XJQ3EEJPvLdwYF7ZRpqNBZx+B9flHN2xmaHuAkp6OzY5sA6AeJJDOv6op7mQK345a7U+BCCigvdCKMicoDyOGrBQUX5plB7kWkrBPPysbCtyN/15QZfKuyGumQTnceIoVeU4moveon7ERZo9ZEvEtR5pO+42p20aJY+TKh7OZ+jBRsuLIxe/pu9sRzEjiBW1YkN5OVg2Bd48SWShSKrbi8hAPJGuNGC8aqmRFWmfgsrJSLWBI7e3mBHBxcs4EhgBCgPECOpWCLVchiJtCFupiBtPN82OtIWcx6MqxxePnG4fikvpsqgOMttxgUqIoyqtvFITN9qMJ8PGKjxbkyBTw1SYmrZeFqdcAgqDIPZfsGtdIpMwkv9GoGHSwtYRTGdVJ0NhGft6CYMUnEOBu5dOiHwfOPbRJQQ9KbTccA2Nu91jaoAHAgqKlPfpKrZ+enI7wAP/U/3MFPMPR6PQY3wWkcW7GZmWEOzAR3sgm4S4ydEjkYzdd5jsK0JjrCldtzkrMC/BAyfLtz8NlAKqu603o22AaAGllnT8MEYRkCZncVA1AnP8WGEkUr2wYNH1U8OYKZwPMtzdQkqwBXzWq9OyUGNDzA2JulhMFC55u2WpUWe2BIeMVSmgW14CjLhSrA3aYmvfyYTOROWiLCXiOpQ+AW7WigD7mRHQVtW5B1WtWPUfGRzvCg3pFlQMaYA+O6Kchuu/mm9qJUHhfLsTfKA1OvluLMzRAu9RhUSMZCLUJ2GqKCg5MrHueZNLbOwGi7NmC2Exx1onhmwHQ1GSYY8VxsXJEfI1Sm9DhDI+lyISBnnrQdnsM+8MDDrMZjw5JlXymapIiFXhYCClMV3+tqPydqG+x/gnZZBOukiuSSFnKFlQQEvRFo5YiA6REM6dSvjyNY1uUt4YtCidgWpacAm7RMFpoDDcUGH+qC4Box0chljSZ931EIJ5SO5eIVSAhLVjuUJcsfp4wzsSGizzqJs+i7/hSWsLkXW1m7MCIcoqXD+bkRPPJuV9gpDQJHZbW9a5QX0rwanNXHLeELDDQTZieuDOyuWHsf5sGE+9GFtzQsLBAG+0pOpVUIPUPD6Sl5HuHBBceTgDdr4PM+dEpLEgBJTWqc/VGJvrpxWLi1LLBjL7tbOGkDOihla0qtN0yPpyjHkXXFXEEEh1Kw12i9rLE7/0oE37Uxuud8yIFCDGIDYsZYBEOlTsQe/VaGqXSzDWx18rIkbxBFk+EIu7cLM8gv8jm4STRgYOVtWnSYl7JVvdkjRAJpbPWwMfAjZNn8MrcoXN0m76wm0LUJpU4MhUm4jsj/5OXLuzQ="
MLDSA_PUB_B64 = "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"

IGNORE_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "test", "tests", "__mocks__", "examples", "vendor", "dist", "build"}
SCAN_EXTS = {".py", ".go", ".rs", ".js", ".ts", ".java", ".c", ".cpp", ".h", ".conf", ".yaml", ".yml", ".pem"}

RULES = [
    ("RSA", 2048, re.compile(r"(RSA\.generate|rsa\.GenerateKey|KeyPairGenerator\.getInstance\([\"']RSA|createPublicKey.*rsa)", re.I)),
    ("ECDSA", 256, re.compile(r"(ecdsa\.GenerateKey|ECDSA|secp256r1|secp256k1|prime256v1|elliptic)", re.I)),
    ("ECDH", 256, re.compile(r"(ecdh|X25519|createECDH|DiffieHellman)", re.I)),
    ("SHA1", 160, re.compile(r"(hashlib\.sha1|crypto/sha1|SHA-1|MessageDigest\.getInstance\([\"']SHA-1)", re.I)),
    ("MD5", 128, re.compile(r"(hashlib\.md5|crypto/md5|MD5)", re.I)),
]

def get_repo_fingerprint(root: Path) -> str:
    try:
        out = subprocess.check_output(["git", "rev-list", "--max-parents=0", "HEAD"], cwd=root, stderr=subprocess.DEVNULL).decode().strip()
        if out:
            return hashlib.sha256(out.encode()).hexdigest()
    except Exception:
        pass
    return hashlib.sha256(str(root.resolve()).encode()).hexdigest()

def scan_directory(root: Path):
    findings = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d.lower() not in IGNORE_DIRS]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            if fpath.suffix.lower() not in SCAN_EXTS:
                continue
            try:
                lines = fpath.read_text(encoding="utf-8", errors="ignore").splitlines()
            except Exception:
                continue
            rel = str(fpath.relative_to(root))
            ctx = "auth" if any(k in rel.lower() for k in ("auth", "tls", "wallet", "vault", "jwt", "cert")) else "general"
            for idx, line in enumerate(lines, start=1):
                for algo, bits, rx in RULES:
                    if rx.search(line):
                        findings.append({"file": rel, "line": idx, "algo": algo, "bits": bits, "context": ctx})
    return findings

def encrypt_and_send(findings, repo_fp, token_json, fix, ttl, env, level):
    cli_x_sec = x25519.X25519PrivateKey.generate()
    srv_x_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(X25519_PUB_B64))
    c_secret = cli_x_sec.exchange(srv_x_pub)

    srv_k_pub = mlkem.MLKEM768PublicKey.from_public_bytes(base64.b64decode(MLKEM_PUB_B64))
    mlkem_ct, pq_secret = srv_k_pub.encapsulate()

    aes_key = HKDF(hashes.SHA256(), 32, None, b"pqc-v2").derive(c_secret + pq_secret)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, json.dumps(findings).encode("utf-8"), None)

    body = {
        "auth_token": json.loads(token_json),
        "repo_fingerprint": repo_fp,
        "request_fix": fix,
        "nonce": base64.b64encode(nonce).decode(),
        "timestamp": int(time.time()),
        "x25519_pub": base64.b64encode(cli_x_sec.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode(),
        "mlkem_ct": base64.b64encode(mlkem_ct).decode(),
        "payload": base64.b64encode(ciphertext).decode(),
        "data_ttl_years": ttl,
        "client_env": env,
        "nist_level": level
    }
    resp = requests.post(f"{API_BASE}/v1/evaluate", json=body, timeout=30)
    if resp.status_code != 200:
        print(f"\n[QRYPTIK API ERROR {resp.status_code}]: {resp.text}")
        sys.exit(1)

    data = resp.json()
    report = data["report"]
    sig = base64.b64decode(data["mldsa_65_sig"])
    d_pub = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(MLDSA_PUB_B64))
    d_pub.verify(sig, json.dumps(report, sort_keys=True).encode("utf-8"))
    print("\n[VERIFIED] Server response signature authentic (NIST FIPS 204 ML-DSA-65).")
    return report

def main():
    parser = argparse.ArgumentParser(prog="qryptik", description="Qryptik Polyglot Post-Quantum Security Scanner")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="Scan a repository for quantum-vulnerable primitives")
    sc.add_argument("path", nargs="?", default=".", help="Target repository path")
    sc.add_argument("--inspect-payload", action="store_true", help="Print exact anonymized payload before sending (Zero-Leak Proof)")
    sc.add_argument("--offline", action="store_true", help="Run strictly offline with zero network calls")
    sc.add_argument("--fix", action="store_true", help="Request 5% canary TLS & Crypto-Agility Wrapper patches")
    sc.add_argument("--executive-summary", action="store_true", help="Print CTO/CISO expense brief for CBOM due diligence")
    sc.add_argument("--ttl", type=float, default=5.0, help="Data shelf-life in years (Mosca X)")
    sc.add_argument("--level", default="3", choices=["1", "3", "5"], help="NIST security level (1=128b, 3=192b, 5=256b)")

    args = parser.parse_args()
    root = Path(args.path).resolve()
    repo_fp = get_repo_fingerprint(root)
    findings = scan_directory(root)

    if args.inspect_payload:
        print(json.dumps({"repo_fingerprint": repo_fp, "findings": findings}, indent=2))
        return
            if args.offline or not os.environ.get("QRYPTIK_TOKEN"):
        print(f"\n[QRYPTIK OFFLINE SCAN] Repo Fingerprint: {repo_fp[:16]}... | Findings: {len(findings)}")
        for f in findings:
            print(f"  - {f['file']}:{f['line']} [{f['algo']}] (context={f['context']})")
        if not args.offline:
            print("\nTip: Set QRYPTIK_TOKEN to run PQC-encrypted cloud evaluation & generate --fix canary patches.")
        return

    report = encrypt_and_send(findings, repo_fp, os.environ["QRYPTIK_TOKEN"], args.fix, args.ttl, "production", args.level)
    print(json.dumps(report, indent=2))

    if args.executive_summary or args.fix:
        print("\n" + "=" * 68)
        print("CTO / CISO POST-QUANTUM RISK BRIEF (NIST FIPS 203/204 & CNSA 2.0)")
        print("="*68)
        print(f"Critical Quantum-Vulnerable Primitives Found: {report['summary']['critical_vulnerabilities']}")
        print(f"Readiness Grade: {report['summary']['pqc_readiness_grade']} | Max Risk Score: {report['summary']['max_risk_score']}/100")
        print("Action: Export signed CycloneDX CBOM Engineering Pack ($249 / Rs 19,999) or enable")
        print("continuous AI-regression PR blocking ($49/mo) at https://workers.dev")

if __name__ == "__main__":
    main()
