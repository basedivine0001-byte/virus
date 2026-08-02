#!/usr/bin/env python3
"""
restore.py — decryptor for the SIMULATED ransomware drill kit.

Reverses sim_ransomware.py exactly:
    [16-byte IV][2-byte BE wrapped-key length][RSA-OAEP wrapped AES key][ciphertext]

Decrypts every *.locked file found under the targets, streams in 1 MiB chunks,
fsyncs output file + directory, renames the plaintext back, and removes the
.locked copy. SKIPS any *.locked file whose AES key cannot be unwrapped with the
provided private key (i.e., it was not produced by this drill kit / this keypair).

DRY-RUN BY DEFAULT — pass --run to actually restore.

Usage:
  python3 restore.py --privkey keys/sim_keys_private.pem --target ~/lab
  python3 restore.py --privkey keys/sim_keys_private.pem --target ~/lab --run
  python3 restore.py --privkey keys/sim_keys_private.pem --target ~/lab --run --force
"""
import argparse
import logging
import os
import struct
import sys
import threading
import time

try:
    from Crypto.Cipher import AES, PKCS1_OAEP
    from Crypto.Hash import SHA256
    from Crypto.PublicKey import RSA
except ImportError as exc:
    sys.exit(f"[!] PyCryptodome required: pip install pycryptodome ({exc})")

CHUNK_SIZE = 1024 * 1024
LOCK_SUFFIX = ".locked"
DEFAULT_KILL_SWITCH = "/tmp/sim_stop"
IV_LEN = 16
LEN_FMT = ">H"


def fsync_dir(path: str) -> None:
    try:
        dfd = os.open(path, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def collect_locked(cfg):
    candidates = []
    seen = set()
    for target in cfg.targets:
        tgt = os.path.abspath(os.path.expanduser(target))
        if not os.path.exists(tgt):
            logging.warning("target does not exist, skipping: %s", tgt)
            continue
        if os.path.isfile(tgt):
            if tgt.endswith(LOCK_SUFFIX) and not os.path.islink(tgt) and tgt not in seen:
                seen.add(tgt)
                candidates.append(tgt)
            continue
        for root, dirs, files in os.walk(tgt):
            for name in files:
                p = os.path.join(root, name)
                if p.endswith(LOCK_SUFFIX) and not os.path.islink(p) and p not in seen:
                    seen.add(p)
                    candidates.append(p)
    candidates.sort()
    return candidates


def restore_file(locked_path: str, cfg, oaep, stats, stop: threading.Event) -> None:
    if stop.is_set():
        return
    original = locked_path[: -len(LOCK_SUFFIX)]
    dirname = os.path.dirname(locked_path) or "."

    if os.path.exists(original) and not cfg.force:
        logging.warning("target already exists (--force to overwrite): %s", original)
        stats["skipped"] += 1
        return

    if cfg.dry_run:
        logging.info("[dry-run] would restore %s -> %s", locked_path, original)
        stats["dry"] += 1
        return

    fd, tmp_path = None, None
    try:
        with open(locked_path, "rb") as fin:
            header = fin.read(IV_LEN + 2)
            if len(header) != IV_LEN + 2:
                raise ValueError("truncated header")
            iv = header[:IV_LEN]
            (wrapped_len,) = struct.unpack(LEN_FMT, header[IV_LEN:])
            if not (128 <= wrapped_len <= 1024):
                raise ValueError(f"implausible wrapped-key length {wrapped_len}")
            wrapped = fin.read(wrapped_len)
            if len(wrapped) != wrapped_len:
                raise ValueError("truncated wrapped key")

            key = oaep.decrypt(wrapped)  # ValueError here => wrong key / not ours
            if len(key) != 32:
                raise ValueError("unwrapped AES key is not 32 bytes")

            import tempfile
            fd, tmp_path = tempfile.mkstemp(prefix=".restore_", suffix=".part", dir=dirname)
            with os.fdopen(fd, "wb") as fout:
                dec = AES.new(key, AES.MODE_CBC, iv)
                pending = None
                while not stop.is_set():
                    chunk = fin.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    if pending is not None:
                        fout.write(dec.decrypt(pending))  # full block, not final
                    pending = chunk
                if stop.is_set():
                    return
                if pending is None:
                    raise ValueError("empty ciphertext")
                final = dec.decrypt(pending)
                pad = final[-1]
                if not (1 <= pad <= 16 and final.endswith(bytes([pad]) * pad)):
                    raise ValueError("invalid PKCS#7 padding")
                fout.write(final[:-pad])
                fout.flush()
                os.fsync(fout.fileno())

        # atomic: temp -> original name, then fsync dir, then remove .locked
        os.replace(tmp_path, original)
        fsync_dir(dirname)
        os.remove(locked_path)
        fsync_dir(dirname)
        stats["restored"] += 1
        logging.info("[+] restored %s -> %s", locked_path, original)
    except ValueError as exc:
        stats["skipped"] += 1
        logging.warning("not a drill file or wrong key, skipping %s: %s", locked_path, exc)
    except Exception as exc:
        stats["failed"] += 1
        logging.error("failed to restore %s: %r", locked_path, exc)
        try:
            if tmp_path and os.path.exists(tmp_path):
                os.remove(tmp_path)
        except OSError:
            pass


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        description="Decryptor for the sim ransomware drill kit (reverses sim_ransomware.py).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="DRY-RUN BY DEFAULT. Pass --run to actually restore.",
    )
    ap.add_argument("--privkey", required=True, metavar="PEM", help="drill private key (from gen_keys.py)")
    ap.add_argument("--privkey-passphrase", default=None, metavar="SECRET",
                    help="passphrase protecting the private key, if any")
    ap.add_argument("--target", action="append", required=True, metavar="PATH",
                    help="directory (or *.locked file) to restore (repeatable)")
    ap.add_argument("--run", action="store_true", help="actually restore (default: dry-run)")
    ap.add_argument("--force", action="store_true", help="overwrite existing plaintext files")
    ap.add_argument("--kill-switch", default=DEFAULT_KILL_SWITCH, metavar="PATH",
                    help=f"abort if this file exists (default: {DEFAULT_KILL_SWITCH})")
    ap.add_argument("--verbose", action="store_true", help="per-file logging")
    args = ap.parse_args(argv)

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(levelname)-7s %(message)s",
        stream=sys.stderr,
    )

    if os.path.exists(args.kill_switch):
        logging.error("kill-switch file %s exists — aborting. Remove it to reset.", args.kill_switch)
        return 2

    try:
        with open(args.privkey, "rb") as fh:
            key = RSA.import_key(fh.read(), passphrase=args.privkey_passphrase)
    except Exception as exc:
        logging.error("cannot load private key: %s", exc)
        return 1
    if not key.has_private():
        logging.error("not a private key: %s", args.privkey)
        return 1
    oaep = PKCS1_OAEP.new(key, hashAlgo=SHA256)

    cfg = argparse.Namespace(targets=args.target, force=args.force, dry_run=not args.run)
    candidates = collect_locked(cfg)
    if not candidates:
        logging.info("no *.locked files found under the given targets.")
        return 0

    logging.info("found %d *.locked file(s) (dry-run=%s)", len(candidates), cfg.dry_run)
    if cfg.dry_run:
        logging.warning("DRY-RUN: nothing will be written. Re-run with --run to restore.")

    stats = {"restored": 0, "dry": 0, "skipped": 0, "failed": 0}
    stop = threading.Event()

    # Worker thread + polite poll loop (checks kill switch, prints progress)
    def worker():
        for p in candidates:
            if stop.is_set():
                break
            restore_file(p, cfg, oaep, stats, stop)

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    last_print = 0.0
    while thread.is_alive():
        if not stop.is_set() and os.path.exists(args.kill_switch):
            logging.warning("kill switch engaged — aborting")
            stop.set()
        now = time.time()
        if now - last_print >= 2.0:
            restored = stats["restored"] + stats["dry"]
            logging.info("progress: %d/%d processed (skipped=%d failed=%d)",
                         restored, len(candidates), stats["skipped"], stats["failed"])
            last_print = now
        time.sleep(0.1)
    thread.join()

    logging.info("=" * 60)
    logging.info("restore summary: restored=%d skipped=%d failed=%d",
                 stats["restored"], stats["skipped"], stats["failed"])
    if stop.is_set():
        logging.warning("aborted by kill switch.")
    if stats["failed"]:
        logging.warning("some files failed — see log above.")
    return 2 if (stats["failed"] or stop.is_set()) else 0


if __name__ == "__main__":
    sys.exit(main())
