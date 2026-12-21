# Deployment examples

`subd` is one binary: run it as a service and point any proxy client at it.

## Linux (systemd)

```sh
install -m 755 target/release/subd /usr/local/bin/subd
useradd --system --home /var/lib/subd --shell /usr/sbin/nologin subd
install -d -o subd -g subd /var/lib/subd /etc/subd
install -m 600 -o subd -g subd token /etc/subd/token
install -m 640 -o subd -g subd config.json /etc/subd/config.json
install -m 644 deploy/subd.service /etc/systemd/system/subd.service
systemctl daemon-reload
systemctl enable --now subd
```

Logs: `journalctl -u subd -f`. Metrics: `curl http://127.0.0.1:18081/metrics`
(set `listen` accordingly; keep it on 127.0.0.1 unless you front it with nginx).

## Windows (service)

The binary builds and runs on Windows as-is. For a service wrapper use
[NSSM](https://nssm.cc/) (no code needed) - or wait for the native `subd service`
mode planned in the roadmap.

```powershell
nssm install subd "C:\subd\subd.exe" run "C:\subd\config.json"
nssm set subd AppDirectory C:\subd
nssm set subd AppStdout C:\subd\subd.log
nssm set subd AppStderr C:\subd\subd.err
nssm start subd
```

Config for a desktop: `"listen": "127.0.0.1:18081"`, `"interval_hours": 4`.
Then in any proxy client add the subscription:

```
http://127.0.0.1:18081/share/col/all-open-whitelist
```

(the `token_file` check applies only if you configure a token).

## Docker

See `docker-compose.yml` in the repository root.
