"""Requires esp-idf-nvs-partition-gen. All credentials here are synthetic."""
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from provision_car import build_image


class ProvisioningTest(TestCase):
    key = "5e90b1c274a83d6f0a519fbe842c73d6"

    def test_rejects_weak_keys_and_checkout_paths(self):
        with TemporaryDirectory() as folder:
            for key in ("", "abc", "1" * 32, "0123456789abcdef" * 2, "a" * 31 + "\n"):
                with self.assertRaises(ValueError):
                    build_image(key, Path(folder) / "nvs.bin")
        with self.assertRaises(ValueError):
            build_image(self.key, Path(__file__).parent / "nvs.bin")

    def test_blank_device_export_is_private_and_never_overwrites(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "sample.bin"
            build_image(self.key, path)
            data = path.read_bytes()
            self.assertEqual(0x6000, len(data))
            for field in (b"car_unlock\0", b"psk\0", self.key.encode() + b"\0"):
                self.assertIn(field, data)
            with self.assertRaises(FileExistsError):
                build_image(self.key, path)
            self.assertEqual(data, path.read_bytes())


if __name__ == "__main__":
    main()
