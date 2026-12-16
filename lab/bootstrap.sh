#!/usr/bin/env bash
set -Eeuo pipefail
exec >>/var/log/pve-lab-bootstrap.log 2>&1
export DEBIAN_FRONTEND=noninteractive
trap 'printf "bootstrap failed at line %s\n" "$LINENO" >/var/lib/pve-dev-lab/failed' ERR
mkdir -p /var/lib/pve-dev-lab
rm -f /var/lib/pve-dev-lab/failed
test "$(hostname)" = pve-lab
test -f /etc/pve-dev-lab-id
source /etc/pve-dev-lab-apt
[[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]]
lock=/etc/pve-dev-lab-packages.lock
if [[ $packages_sha256 != refresh ]]; then
    printf '%s  %s\n' "$packages_sha256" "$lock" | sha256sum --check
fi

install_packages() {
    local package version
    local -a requests=()
    for package in "$@"; do
        if [[ $packages_sha256 == refresh ]]; then
            requests+=("$package")
        else
            version=$(awk -v name="$package" '$1 == name { print $2 }' "$lock")
            test -n "$version"
            requests+=("$package=$version")
        fi
    done
    apt-get install -y "${requests[@]}"
}

if ! grep -q '10.0.2.15 pve-lab.test pve-lab' /etc/hosts; then
    printf '\n10.0.2.15 pve-lab.test pve-lab\n' >>/etc/hosts
fi
if ! test -f /var/lib/pve-dev-lab/kernel-installed; then
    printf 'grub-pc grub-pc/install_devices multiselect /dev/vda\ngrub-pc grub-pc/install_devices_empty boolean false\n' | debconf-set-selections
    key=/usr/share/keyrings/pve-lab-proxmox.gpg
    curl --fail --location --retry 3 "$key_url" -o "$key"
    printf '%s  %s\n' "$key_sha256" "$key" | sha256sum --check

    # Ignore the cloud image's rolling sources and any added by packages.
    # Both snapshot mirrors serve the same date. Only snapshot expiration
    # checks are relaxed, with Debian's signed Release metadata still required.
    cat >/etc/apt/apt.conf.d/99pve-lab <<'APT'
Dir::Etc::sourcelist "pve-lab.list";
Dir::Etc::sourceparts "-";
Dir::Etc::preferences "pve-lab.pref";
Dir::Etc::preferencesparts "-";
Acquire::Retries "5";
Acquire::Languages "none";
APT::Update::Error-Mode "any";
APT::Periodic::Enable "0";
APT
    for archive in debian debian-security; do
        {
            printf 'https://snapshot.debian.org/archive/%s/%s/\tpriority:1\n' "$archive" "$snapshot"
            printf 'https://snapshot-cloudflare.debian.org/archive/%s/%s/\tpriority:2\n' "$archive" "$snapshot"
        } >"/etc/apt/$archive.mirrors"
    done
    cat >/etc/apt/pve-lab.list <<'SOURCES'
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] mirror+file:/etc/apt/debian.mirrors trixie main
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] mirror+file:/etc/apt/debian.mirrors trixie-updates main
deb [signed-by=/usr/share/keyrings/debian-archive-keyring.gpg check-valid-until=no] mirror+file:/etc/apt/debian-security.mirrors trixie-security main
deb [signed-by=/usr/share/keyrings/pve-lab-proxmox.gpg] http://download.proxmox.com/debian/pve trixie pve-no-subscription
SOURCES
    if [[ $packages_sha256 != refresh ]]; then
        # Specific version pins win over the negative default for every
        # dependency. Let APT handle replacements and residual config files.
        awk '{ printf "Package: %s\nPin: version %s\nPin-Priority: 1001\n\n", $1, $2 }
             END { print "Package: *\nPin: release *\nPin-Priority: -1" }' "$lock" >/etc/apt/pve-lab.pref
    fi
    apt-get update
    install_packages proxmox-default-kernel
    touch /var/lib/pve-dev-lab/kernel-installed
    systemctl reboot
    exit 0
fi
if ! uname -r | grep -q -- '-pve$'; then
    printf 'Proxmox kernel was installed but not booted\n' >&2
    exit 1
fi
if ! test -f /var/lib/pve-dev-lab/ready; then
    printf 'postfix postfix/mailname string pve-lab.test\npostfix postfix/main_mailer_type select Local only\n' | debconf-set-selections
    # Keep the same authenticated package indexes across the kernel reboot.
    install_packages proxmox-ve postfix open-iscsi chrony zfsutils-linux
    systemctl enable --now pve-cluster pvedaemon pveproxy pvestatd
    pveversion --verbose >/var/lib/pve-dev-lab/package-versions.txt
    dpkg-query -W >/var/lib/pve-dev-lab/dpkg-versions.txt
    if [[ $packages_sha256 != refresh ]]; then
        diff -u "$lock" /var/lib/pve-dev-lab/dpkg-versions.txt
    fi
    touch /var/lib/pve-dev-lab/ready
fi
