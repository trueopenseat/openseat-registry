# OpenSeat Registry for RHEL / Rocky Linux 8 and 9, x86_64 (story 1.4).
# Built by scripts/build-release.sh from the static musl binary; nothing
# is compiled here.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none

Name:           openseat-registry
Version:        %{version}
Release:        1
Summary:        OpenSeat Registry: a gated package registry
License:        Apache-2.0
URL:            https://github.com/trueopenseat/openseat-registry
Source0:        openseat-registry
Source1:        openseat-registry.service
Source2:        registry.toml.example
Source3:        LICENSE
Source4:        NOTICE
Requires:       systemd >= 239
Requires:       ca-certificates
BuildArch:      x86_64

%description
Proxies, hosts and snapshots package repositories behind a scan gate:
every byte is scanned before it is visible. One static binary runs as one
unprivileged process (SQLite, local blobs) or as several replicas over
Postgres and S3. The systemd unit runs it as a dynamic user.

%install
install -D -m 0755 %{SOURCE0} %{buildroot}/usr/bin/openseat-registry
install -D -m 0644 %{SOURCE1} %{buildroot}/usr/lib/systemd/system/openseat-registry.service
install -D -m 0644 %{SOURCE2} %{buildroot}/usr/share/openseat-registry/registry.toml.example
install -D -m 0644 %{SOURCE3} %{buildroot}/usr/share/licenses/openseat-registry/LICENSE
install -D -m 0644 %{SOURCE4} %{buildroot}/usr/share/licenses/openseat-registry/NOTICE

%files
/usr/bin/openseat-registry
/usr/lib/systemd/system/openseat-registry.service
/usr/share/openseat-registry/registry.toml.example
%license /usr/share/licenses/openseat-registry/LICENSE
%license /usr/share/licenses/openseat-registry/NOTICE

# RHEL convention: installed and enabled by the administrator, not started.
%post
if [ -d /run/systemd/system ]; then systemctl daemon-reload || :; fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now openseat-registry.service || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload || :
    if [ "$1" -ge 1 ]; then systemctl try-restart openseat-registry.service || :; fi
fi
