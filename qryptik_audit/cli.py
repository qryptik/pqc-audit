import os, re, sys, json, time, base64, hashlib, argparse, subprocess
from pathlib import Path
import requests
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.asymmetric import x25519, mlkem, mldsa
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

CFG = json.loads((Path(__file__).parent / "keys.json").read_text(encoding="utf-8"))
API_BASE = os.environ.get("QRYPTIK_API_URL", CFG["api_base"])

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
    srv_x_pub = x25519.X25519PublicKey.from_public_bytes(base64.b64decode(CFG["x25519_pub"]))
    c_secret = cli_x_sec.exchange(srv_x_pub)

    srv_k_pub = mlkem.MLKEM768PublicKey.from_public_bytes(base64.b64decode(CFG["mlkem_pub"]))
    pq_secret, mlkem_ct = srv_k_pub.encapsulate()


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
    d_pub = mldsa.MLDSA65PublicKey.from_public_bytes(base64.b64decode(CFG["mldsa_pub"]))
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

        if args.offline:
        print(f"\n[QRYPTIK OFFLINE AUDIT] Scanned {root} | Found {len(findings)} classical primitives.")
        for f in findings[:10]:
            print(f"  - {f['file']}:{f['line']} [{f['algo']}-{f['bits']}] ({f['context']})")
        if findings:
            sample = findings[0]
            print(f"\n[SAMPLE HYBRID PATCH PREVIEW — {sample['file']}:{sample['line']}]")
            print("  - Classical (Vulnerable): X25519 / RSA-2048 / ECDSA-P256")
            print("  + Qryptik FIPS 203/204:   Hybrid X25519 + ML-KEM-768 (5% Canary Safe)")
            print(f"\n-> Unlock automated --fix patches for all {len(findings)} findings & signed CBOMs:")
            print("   Claim your free trial token at https://workers.dev")
        return


    if args.executive_summary or args.fix:
        print("\n" + "=" * 68)
        print("CTO / CISO POST-QUANTUM RISK BRIEF (NIST FIPS 203/204 & CNSA 2.0)")
        print("=" * 68)
        print(f"Critical Quantum-Vulnerable Primitives Found: {report['summary']['critical_vulnerabilities']}")
        print(f"Readiness Grade: {report['summary']['pqc_readiness_grade']} | Max Risk Score: {report['summary']['max_risk_score']}/100")
        print("Action: Export signed CycloneDX CBOM Engineering Pack ($249 / Rs 19,999) or enable")
        print("continuous AI-regression PR blocking ($49/mo) at https://workers.dev")

if __name__ == "__main__":
    main()


