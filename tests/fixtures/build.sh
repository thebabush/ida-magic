#!/usr/bin/env bash
# Rebuild the x86-64 ELF fixtures from their C sources. They are never executed by the tests:
# IDA only analyses them. Freestanding static links keep each file to a few kilobytes.
set -eu
cd "$(dirname "$0")"
for name in adder scaler; do
  gcc -O1 -fno-inline -ffreestanding -nostdlib -static -fno-pic -no-pie \
    -fno-asynchronous-unwind-tables -fno-stack-protector -fcf-protection=none \
    -Wl,--build-id=none -Wl,-z,noseparate-code -Wl,-z,max-page-size=0x1000 \
    -o "$name.elf" "$name.c"
done
