#!/usr/bin/env python3
"""Store compressed copies of committed BPF ELF objects for Go embedding."""

import argparse
import gzip
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()

    sensor = Path(__file__).resolve().parents[1] / "internal" / "sensor"
    stem_name = "sensorbpf_x86_bpfel" if args.arch == "amd64" else "sensorbpf_arm64_bpfel"
    stem = sensor / stem_name
    obj = stem.with_suffix(".o")
    packed = stem.with_suffix(".o.gz")
    binding = stem.with_suffix(".go")
    raw = obj.read_bytes()
    text = binding.read_text(encoding="utf-8")
    loader = "spec, err := loadCompressedSensorBPF(_SensorbpfBytes)"
    embed = "//go:embed " + packed.name
    if not args.check:
        if loader not in text:
            reader = "reader := bytes.NewReader(_SensorbpfBytes)"
            load = "spec, err := ebpf.LoadCollectionSpecFromReader(reader)"
            old = {
                '\t"bytes"\n': "",
                f"{reader}\n\t{load}": loader,
                "//go:embed " + obj.name + "\n": embed + "\n",
            }
            for original, replacement in old.items():
                if text.count(original) != 1:
                    parser.exit(1, f"{binding.name}: unexpected bpf2go output\n")
                text = text.replace(original, replacement)
            binding.write_text(text, encoding="utf-8")
        with packed.open("wb") as output:
            with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=output, mtime=0) as stream:
                stream.write(raw)
    if loader not in text or embed + "\n" not in text or gzip.decompress(packed.read_bytes()) != raw:
        parser.exit(1, "ARM64 compressed BPF object or binding is stale; regenerate it\n")


if __name__ == "__main__":
    main()
