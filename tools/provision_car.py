"""Create an NVS partition for a blank C3. Never connects to or writes a board."""
import argparse
import getpass
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def build_image(key: str, output: Path) -> None:
    """The exported partition contains a plaintext device credential."""
    if not re.fullmatch(r"[0-9a-fA-F]{32}", key) or len(set(key.lower())) < 8:
        raise ValueError("Use a random 32-character hexadecimal key from Remote Key.")
    if any(key == (key[:n] * 32)[:32] for n in range(1, 17)):
        raise ValueError("Use a fresh random key without a repeating pattern.")
    output = output.resolve()
    if output.suffix.lower() != ".bin" or output.is_relative_to(Path(__file__).resolve().parents[1]):
        raise ValueError("Choose a private .bin path outside this checkout.")
    if output.exists():
        raise FileExistsError("Destination already exists.")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        (work / "input.csv").write_text(
            "key,type,encoding,value\ncar_unlock,namespace,,\npsk,data,string," + key + "\n",
            encoding="ascii",
        )
        result = subprocess.run(
            [sys.executable, "-m", "esp_idf_nvs_partition_gen", "generate", "input.csv", "nvs.bin", "0x6000"],
            cwd=work, capture_output=True,
        )
        if result.returncode:
            raise RuntimeError("NVS generation failed. Install esp-idf-nvs-partition-gen in this Python environment.")
        data = (work / "nvs.bin").read_bytes()
        if len(data) != 0x6000 or key.encode() + b"\0" not in data:
            raise RuntimeError("Unexpected NVS output. No file exported.")
        with os.fdopen(
                os.open(output, os.O_EXCL | os.O_WRONLY | os.O_CREAT | getattr(os, "O_BINARY", 0), 0o600), "wb") as out:
            out.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="New private file outside this checkout")
    args = parser.parse_args()
    if not sys.stdin.isatty():
        parser.error("Run interactively so the key stays out of shell arguments and logs.")
    try:
        key = getpass.getpass("Device PSK from your password manager (32 hex characters): ")
        if key != getpass.getpass("Confirm device PSK: "):
            parser.error("Keys differ.")
        build_image(key, args.output)
    except (OSError, ValueError, RuntimeError) as error:
        parser.error(str(error))
    print("Created private NVS image for a blank board only. It contains your key. Never distribute it.")


if __name__ == "__main__":
    main()
