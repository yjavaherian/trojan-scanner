# Trojan Cloudflare Scanner

Fast terminal scanner for Linux, macOS, and Windows that finds Cloudflare IPv4 addresses that work with a Trojan-over-WebSocket server.

The scanner verifies real usability for each candidate IP:

1. TCP connect to the candidate IP and Trojan port.
2. TLS handshake using the Trojan URL SNI.
3. WebSocket upgrade using the Trojan URL `host` and `path`.
4. Trojan `CONNECT` through the tunnel.
5. HTTPS download through the tunnel from a probe host.

Candidates are narrowed in three stages:

1. **Discover:** every candidate is checked once, in parallel, with a small download.
2. **Latency:** the fastest candidates are checked three more times under light load.
3. **Speed:** the finalists download a larger file one at a time, so they do not compete for your connection. The slower half is dropped after each round.

Progress goes to stderr and the final ranking to stdout. Values are medians, and failed attempts lower the score. The IP in your link is always tested too, and marked `(current)`. Press Ctrl-C to stop early and rank what has been measured so far.

Close other downloads and any VPN while scanning, since both affect the results.

## Download

Download a `.tar.gz` archive from the [Releases section](https://github.com/yjavaherian/trojan-scanner/releases/latest):

| Platform | Archive suffix | Binary |
| --- | --- | --- |
| Linux x64 (amd64) | `linux_amd64.tar.gz` | `trojan-scanner` |
| macOS Apple Silicon (M series) | `darwin_arm64.tar.gz` | `trojan-scanner` |
| Windows x64 | `windows_amd64.tar.gz` | `trojan-scanner.exe` |

Extract with `tar -xzf <archive.tar.gz>` and open a terminal in the extracted directory. On Windows, run `.\trojan-scanner.exe` in PowerShell in place of `./trojan-scanner` in the examples below. Each release includes `SHA256SUMS` for archive verification.

## Build from source

Requires Go 1.26 or newer.

```bash
go build -o trojan-scanner .
```

To build all three release archives locally:

```bash
bash scripts/build-release.sh v0.1.0
```

Archives are written to `dist/`. Maintainers can publish a release by pushing a version tag; GitHub Actions builds and uploads all three archives automatically:

```bash
git tag -a v0.1.0 -m 'Release v0.1.0'
git push origin v0.1.0
```

## Scan Your Own IPs

```bash
./trojan-scanner \
  --url 'trojan://...' \
  --ips '104.16.0.0/24,172.64.0.1'
```

## Scan Cloudflare Ranges

Full Cloudflare IPv4 scanning is large. Start with one address per `/24`, then increase coverage.

```bash
./trojan-scanner \
  --url 'trojan://...' \
  --full-cloudflare \
  --sample-per-cidr 1
```

To scan every embedded Cloudflare IPv4 address, omit `--sample-per-cidr`. This can take a long time.

## Flags

- `--ips`: Comma-separated IPv4 addresses or CIDRs.
- `--ip-file`: File with one IPv4 address or CIDR per line.
- `--full-cloudflare`: Use embedded Cloudflare IPv4 ranges.
- `--sample-per-cidr`: Deterministically sample this many addresses from each `/24` block inside every CIDR instead of expanding it fully.
- `--sample-seed`: Seed for deterministic address sampling within each `/24`. Default: `0`.
- `--max-candidates`: Stop generating candidates after this many. Default: no limit.
- `--workers`: Concurrent workers for the discovery stage. Default: `128`.
- `--timeout`: Timeout for connecting and the small download. Default: `8s`.
- `--connect-timeout`: TCP connect timeout. Default: `2s`.
- `--finalists`: Number of addresses to speed test. `0` skips speed tests. Default: `32`.
- `--rounds`: Speed test rounds. Default: `5`.
- `--top`: Number of results to print. Default: `10`.
- `--small-bytes`: Small download size, used for latency. Default: `10240`.
- `--large-bytes`: Extra bytes downloaded per speed test. Default: `8388608`. With the default probe host, the total with `--small-bytes` cannot exceed 10 MB.
- `--throughput-duration`: Maximum time per speed test. Default: `4s`.
- `--probe-host`, `--probe-port`, `--probe-path`: HTTPS target fetched through the Trojan tunnel. Default host is `speed.cloudflare.com`.
- `--verbose`: Print failed candidate errors.
- `--insecure`: Skip certificate verification for the outer TLS connection.
