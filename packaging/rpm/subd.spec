Name:           subd
Version:        0.3.0
Release:        1%{?dist}
Summary:        Self-hosted subscription service for VPN proxy pools
License:        MIT
URL:            https://github.com/MLNekit/subd
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz
BuildRequires:  rust cargo
Requires:       curl
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

%description
Aggregates public proxy subscriptions, deduplicates and verifies nodes
through Xray, and serves the working set in several client formats from
one small binary.

%prep
%autosetup

%build
cargo build --release --locked

%install
install -Dm755 target/release/subd %{buildroot}%{_bindir}/subd
install -Dm644 deploy/subd.service %{buildroot}%{_unitdir}/subd.service
install -Dm644 config.example.json %{buildroot}%{_sysconfdir}/subd/config.json

%post
systemctl daemon-reload || :

%preun
if [ $1 -eq 0 ]; then
  systemctl disable --now subd.service || :
fi

%postun
systemctl daemon-reload || :

%files
%{_bindir}/subd
%{_unitdir}/subd.service
%config(noreplace) %{_sysconfdir}/subd/config.json
%license LICENSE

%changelog
* Mon Dec 21 2026 Nikita <andreevnikita02@gmail.com> - 0.3.0-1
- Initial package
