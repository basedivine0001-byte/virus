#!/usr/bin/env python3
"""
gen_keys.py — generate the RSA keypair for the SIMULATED ransomware drill kit.

Creates:
  <name>_private.pem   (PKCS#8 PEM, chmod 600)
  <name>_public.pem    (SubjectPublicKeyInfo PEM)

The PUBLIC key is embedded into sim_ransomware.py (SIM_PUBLIC_KEY_PEM) or passed
with --pubkey. The PRIVATE key is used only by restore.py and must stay in the
drill team's custody / offline.

Usage:
  python3 gen_keys.py --out-dir ./keys --name sim_keys
  python3 gen_keys.py --out-dir ./keys --name sim_keys --passphrase secret
"""
import argparse
import os
import sys

try:
    from Crypto.Cipher import PKCS1_OAEP
    from Crypto.Hash import SHA256
    from Crypto.PublicKey import RSA
    from Crypto.Random import get_random_bytes
except ImportError as exc:
    sys.exit(f"[!] PyCryptodome required: pip install pycryptodome ({exc})")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Generate the RSA keypair for the sim ransomware drill kit.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    ap.add_argument("--out-dir", default=".", metavar="DIR", help="where to write the PEM files (default: .)")
    ap.add_argument("--name", default="sim_keys", metavar="NAME", help="key file base name (default: sim_keys)")
    ap.add_argument("--bits", type=int, default=2048, metavar="N", help="RSA modulus size, >= 2048 (default: 2048)")
    ap.add_argument("--passphrase", default=None, metavar="SECRET", help="encrypt the private key PEM with a passphrase")
    args = ap.parse_args(argv)

    if args.bits < 2048:
        print("[!] Refusing: RSA < 2048 bits is below the spec for this kit.")
        return 1

    outdir = os.path.abspath(os.path.expanduser(args.out_dir))
    os.makedirs(outdir, exist_ok=True)
    priv_path = os.path.join(outdir, f"{args.name}_private.pem")
    pub_path = os.path.join(outdir, f"{args.name}_public.pem")
    if os.path.exists(priv_path) or os.path.exists(pub_path):
        print(f"[!] Refusing to overwrite existing keys in {outdir}")
        return 1

    print(f"[*] Generating RSA-{args.bits} keypair ...")
    key = RSA.generate(args.bits)
    pub = key.publickey()

    priv_pem = key.export_key(
        format="PEM",
        passphrase=args.passphrase,
        pkcs=8,
        protection="PBKDF2WithHMAC-SHA256AndAES256-CBC",
    )
    pub_pem = pub.export_key(format="PEM")

    fd = os.open(priv_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(priv_pem)
    with open(pub_path, "wb") as fh:
        fh.write(pub_pem)

    # QA: wrap + unwrap a random 32-byte AES key with the exact OAEP params used by the kit.
    try:
        dummy = get_random_bytes(32)
        wrapped = PKCS1_OAEP.new(pub, hashAlgo=SHA256).encrypt(dummy)
        unwrapped = PKCS1_OAEP.new(key, hashAlgo=SHA256).decrypt(wrapped)
        assert unwrapped == dummy
        print("[+] OAEP(SHA-256) round-trip on public key: OK")
    except Exception as exc:
        print(f"[!] QA round-trip failed: {exc}")
        return 1

    print(f"[+] private key : {priv_path}   (keep offline with the drill team)")
    print(f"[+] public  key : {pub_path}")
    print("[*] Embed into sim_ransomware.py or pass it with --pubkey:")
    print()
    print('SIM_PUBLIC_KEY_PEM = """')
    print(pub_pem.decode().rstrip())
    print('"""')
    print()
    print(f"[*] Drill usage:  python3 sim_ransomware.py --pubkey {pub_path} --target <dir> [--run]")
    return 0


if __name__ == "__main__":
    sys.exit(main())
