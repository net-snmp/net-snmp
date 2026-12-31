#!/bin/sh

set -e

scriptdir="$(cd "$(dirname "$0")" && pwd)"

install_android_ndk() {
    echo "Installing Android NDK..."
    wget --quiet https://dl.google.com/android/repository/android-ndk-r27d-linux.zip
    unzip -oq android-ndk-r27d-linux.zip
}

case "$(uname)" in
    Linux)
	case "$MODE" in
	    Android)
		install_android_ndk
		packages="
		    make
		    util-linux
		"
		;;
	    *)
		packages="
		    libatm1-dev
		    libkrb5-dev
		    libmariadb-dev
		    libmariadb-dev-compat
		    libmysqlclient-dev
		    libncurses-dev
		    libncurses5-dev
		    libnl-route-3-dev
		    libpci-dev
		    libpcre2-dev
		    libpcre3-dev
		    libperl-dev
		    libsensors-dev
		    libssh2-1-dev
		    libssl-dev
		    make
		    openssh-client
		    openssh-server
		    pkg-config
		    python3-dev
		    python3-setuptools
		    util-linux
		"
		;;
	esac
	rm -f /etc/apt/sources.list.d/microsoft-prod.list
	apt-get update
	for p in ${packages}; do
	    apt-get install -qq -o=Dpkg::Use-Pty=0 -y "$p" || true
	done
	true
	;;
    FreeBSD)
	pkg install -y bash
	pkg install -y gawk
	pkg install -y git
	pkg install -y krb5
	pkg install -y libssh2
	pkg install -y perl5
	pkg install -y python3
	pyver=$(python3 -c 'import sys; print(f"{sys.version_info.major}{sys.version_info.minor}")')
	pkg install -y "py${pyver}-setuptools"
	if [ ! -e /usr/bin/perl ]; then
	    ln -s /usr/local/bin/perl /usr/bin/perl
	fi
	git config --global --add safe.directory "$(dirname "$scriptdir")"
	;;
    OpenBSD)
	pkg_add bash gawk git libssh2
	git config --global --add safe.directory "$(dirname "$scriptdir")"
	;;
esac

case "$(uname -a)" in
    MSYS*|MINGW*)
	pacman --noconfirm --remove mingw-w64-x86_64-gcc-ada || true
	pacman --noconfirm --remove mingw-w64-x86_64-gcc-fortran || true
	pacman --noconfirm --remove mingw-w64-x86_64-gcc-libgfortran || true
	pacman --noconfirm --remove mingw-w64-x86_64-gcc-objc || true
	pacman --noconfirm --sync --refresh
	pacman --noconfirm --sync --needed coreutils
	pacman --noconfirm --sync --needed diffutils
	pacman --noconfirm --sync --needed make
	pacman --noconfirm --sync --needed perl-ExtUtils-MakeMaker
	pacman --noconfirm --sync --needed perl-Test-Harness
	pacman --noconfirm --sync --needed procps-ng
	;;
esac
case "$(uname -a)" in
    MSYS*x86_64*)
	pacman --noconfirm --sync --needed openssl-devel
	pacman --noconfirm --sync --needed pkg-config
	;;
    MINGW64*)
	pacman --noconfirm --sync --needed mingw-w64-x86_64-gcc
	pacman --noconfirm --sync --needed mingw-w64-x86_64-libmariadbclient
	pacman --noconfirm --sync --needed mingw-w64-x86_64-openssl
	pacman --noconfirm --sync --needed mingw-w64-x86_64-pkgconf ||
	    pacman --noconfirm --sync --needed mingw-w64-x86_64-pkg-config
	export PATH="/mingw64/bin:$PATH"
	;;
esac

run_as_user() {
    if [ -n "$SUDO_UID" ] && [ -n "$SUDO_GID" ]; then
	if type setpriv >/dev/null 2>&1; then
	    setpriv --reuid="$SUDO_UID" --regid="$SUDO_GID" --init-groups \
		    --inh-caps=-CHOWN,-SETUID,-SETGID "$@"
	elif [ -n "${SUDO_USER}" ]; then
	    sudo -u "${SUDO_USER}" "$@"
	else
	    "$@"
	fi
    else
	"$@"
    fi
}

case "$MODE" in
    openssl-main)
	run_as_user "${scriptdir}/openssl-main.sh"
	;;
    wolfssl)
	run_as_user "${scriptdir}/wolfssl.sh"
	;;
esac
