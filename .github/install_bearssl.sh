#!/bin/sh

set -e

ver="$1"
destdir="$2"
shift 2

if [ -z "${ver}" ] || [ -z "${destdir}" ]; then
	echo tag/branch and destdir required
	exit 1
fi

echo
echo --------------------------------------
echo Installing BearSSL version ${ver}
echo --------------------------------------

cd /tmp

rm -rf bearssl
git clone -b "${ver}" https://bearssl.org/git/BearSSL bearssl
cd bearssl
make -j 4 "$@"
$SUDO mkdir -p ${destdir}/include ${destdir}/lib
$SUDO cp build/libbearssl.a ${destdir}/lib
$SUDO cp inc/*.h ${destdir}/include
