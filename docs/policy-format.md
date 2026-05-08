# Blacklist Policy Format

The IDS accepts blacklist entries from the `-blacklist-ip` flag and from an
optional policy file passed with `-policy-file`.

## CLI Policy

The CLI accepts comma-separated exact IPv4 addresses and CIDR ranges:

```sh
sudo ./bin/runtime-ids -iface eth0 -blacklist-ip 10.0.0.66,192.168.1.0/24
```

Exact IPv4 addresses are loaded into the `ip_blacklist` hash map. CIDR ranges
are loaded into the `ip_blacklist_cidrs` LPM trie.

## File Policy

Policy files contain one entry per line:

```text
# Exact address
10.0.0.66

# CIDR range
192.168.1.0/24
```

Blank lines and comments are ignored. Inline comments are also supported:

```text
203.0.113.10 # temporary block
```
