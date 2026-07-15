#!/bin/sh
set -eu

package_list=$(cargo package --locked --allow-dirty --list)
printf '%s\n' "$package_list" |
while IFS= read -r path; do
    case "$path" in
        *.bin|*.BIN|*.cap|*.CAP|*.dll|*.DLL|*.exe|*.EXE|*.hex|*.HEX|*.pdb|*.PDB|*.rom|*.ROM|*.sys|*.SYS)
            echo "refusing package containing vendor/binary artifact: $path" >&2
            exit 1
            ;;
    esac
done
