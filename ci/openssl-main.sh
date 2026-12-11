#!/bin/sh

set -e

cd "$(dirname "$0")/../.."
if [ ! -e openssl ]; then
    git clone --depth=1 https://github.com/openssl/openssl.git
    cd openssl
else
    cd openssl
    git fetch --depth=1 origin
    git reset --hard FETCH_HEAD
    git clean -fdx
fi
if command -v nproc >/dev/null 2>&1; then
    nproc=$(nproc)
elif sysctl -n hw.ncpu >/dev/null 2>&1; then
    nproc=$(sysctl -n hw.ncpu)
else
    nproc=1
fi
rm -rf "${PWD}-inst"
perl ./Configure no-docs --prefix="${PWD}-inst"
make -sj"${nproc}"
make -s install
