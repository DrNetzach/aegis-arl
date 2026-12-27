#!/usr/bin/env bash
# Research-only build, source hash locked, no installation or binary in repo.
set -euo pipefail
umask 077
if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  printf '%s\n' 'usage: build_native_linux.sh EMPTY_BUILD_DIR [VERIFIED_OPENSSL_TARBALL]' >&2
  exit 2
fi
bridge="$(cd -- "$(dirname -- "$0")" && pwd)/ArlOpenSSLLab.c"
mkdir -p -- "$1"
root="$(cd -- "$1" && pwd)"
test -z "$(find "$root" -mindepth 1 -maxdepth 1 -print -quit)"
archive="$root/openssl-4.1.1.tar.gz"
expected=cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
if [ "$#" -eq 2 ]; then cp -- "$2" "$archive"; else
  curl -fL --proto '=https' -o "$archive" \
    https://github.com/openssl/openssl/releases/download/openssl-4.1.1/openssl-4.1.1.tar.gz
fi
printf '%s  %s\n' "$expected" "$archive" | sha256sum -c
tar -xzf "$archive" -C "$root"
mkdir "$root/build"
cd "$root/build"
perl "$root/openssl-4.1.1/Configure" linux-x86_64 no-shared no-tests no-docs no-comp \
   --prefix="$root/unused-install" --openssldir="$root/unused-install/ssl"
make -j 2 build_libs
gcc -fPIC -shared -O2 -fvisibility=hidden -Wall -Wextra -Werror -Wl,-Bsymbolic -Wl,--exclude-libs,ALL \
  -I"$root/build/include" -I"$root/openssl-4.1.1/include" "$bridge" \
  "$root/build/libcrypto.a" -ldl -pthread -o "$root/libarl_openssl_lab.so"
printf 'ARL_G3_BACKEND=native\nARL_G3_NATIVE=%s\nARL_G3_NATIVE_SHA256=%s\n' "$root/libarl_openssl_lab.so" \
  "$(sha256sum "$root/libarl_openssl_lab.so" | cut -d' ' -f1)"
ldd "$root/libarl_openssl_lab.so"
