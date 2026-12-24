# Deployment examples

`subd` is one binary: run it as a service and point any proxy client at it.

## Linux (systemd)

```sh
# /usr/bin: the path the packaged unit expects (packages create the user too)
install -m 755 target/release/subd /usr/bin/subd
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

## Verify an install

```sh
subd validate /etc/subd/config.json   # config, token file, data dir, listen address, registry
curl -s http://127.0.0.1:18081/health # -> ok
curl -s http://127.0.0.1:18081/metrics | head
```

## macOS (launchd)

```sh
sudo install -m 755 target/release/subd /usr/local/bin/subd
sudo mkdir -p /usr/local/etc/subd /usr/local/var/subd /usr/local/var/log
sudo install -m 640 config.json /usr/local/etc/subd/config.json
sudo install -m 644 deploy/dev.mlnekit.subd.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/dev.mlnekit.subd.plist
```

Logs: `/usr/local/var/log/subd.log` and `subd.err`. Stop/reload:
`sudo launchctl bootout system/dev.mlnekit.subd` then bootstrap again.
`KeepAlive` restarts the service only after a failure, not after a clean
SIGTERM stop (systemd's `Restart=on-failure`).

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

`docker-compose.yml` builds the image and mounts `./data`, `./config.json`,
`./token` and the host Xray binary. In `config.json` set
`"listen": "0.0.0.0:18081"` and `"data_dir": "/data"` - loopback inside the
container is not reachable from the host. The subscription is then at
`http://127.0.0.1:13002/share/col/<name>`.

```sh
docker compose up -d --build
docker compose logs -f
```

The image runs as root for compatibility with existing data directories; add
`user: "1000:1000"` in the compose file (a user that owns `./data`) to run it
unprivileged.
