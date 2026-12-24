# Design decisions

Short record of the choices behind `subd` and why the alternatives lost.

## One binary, three commands

`build`, `check`, `serve` (+ `run` as the scheduler). Each step is independently
runnable and inspectable; `run` just composes them. This keeps debugging simple:
you can reproduce any stage by hand.

## No async runtime

The workload is: a few thousand blocking TCP connects, short-lived Xray processes
and curl probes, a handful of HTTP requests. `std::thread::scope` with a work
queue covers that on a 2-core box. Tokio would add a runtime, complexity and
nothing measurable here.

## Xray as the proxy engine, not reimplemented

Testing a node means speaking its protocol (VLESS/Vmess/Trojan/Hysteria2/...,
XHTTP/ws/grpc, Reality, ...). Reimplementing that in Rust would be a second
Xray. Instead `subd` generates an Xray outbound config, starts the real Xray
binary for ~seconds and probes through its SOCKS inbound - the same engine the
clients use.

## curl for probes

Every target platform has curl; it handles SOCKS5, TLS, redirects and timeouts.
Pulling an HTTP stack into the process would buy nothing for a reachability test.

## Files instead of a database

`registry.json` (a few MB) and the artifact are plain JSON. Backup is `cp`,
inspection is `jq`, migration is a code path in `Registry::load`. A database
would add a service, a schema and a dependency for zero benefit at this scale.

## Registry as memory

Every seen node keeps its full config and history. Nodes missing from the
sources are still tested, and working ones are merged back into the artifact.
The registry is the only stateful part and is written atomically with mode 600.

## Config-driven extensibility

Sources, services, UA→format routing, geo endpoint, timeouts, workers and the
interval live in `config.json`. Adding a client means editing a map, not code.

## Safety guards over heroics

A sweep that produced nothing (or shrank more than 70% of a previous artifact of
at least 20 nodes) is discarded and the previous artifact stays. Stale beats empty: an empty subscription wipes every
client's list.

## Bounded DNS

The system resolver has no timeout and can block for minutes on dead domains.
Resolution goes through a helper thread with a 3s wait; the IP is used for the
TCP pre-check, Xray does its own dial.
