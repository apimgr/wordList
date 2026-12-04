# I2P eepsite

I2P support is built into the server. The eepsite is enabled by default in an
application container and disabled by default on bare metal and in a VM. Set
`server.i2p.enabled` or first-run-only `I2P_ENABLED` sets activation; `--i2p` is a per-run override.
No router is contacted and no backend port is allocated while I2P is disabled.

When enabled, the server prefers a dedicated `i2pd` process. If no `i2pd`
binary is available, it can use an existing SAMv3 bridge, whose default address
is `127.0.0.1:7656`. If neither provider is available, the clearnet server
continues without an eepsite. The I2P backend uses a separate plain HTTP
loopback listener; it does not use TLS or the Tor PROXY protocol.

## Configuration

```yaml
server:
  i2p:
    enabled: false
    expose: false
    binary: ""
    sam_address: "127.0.0.1:7656"
    virtual_port: 80
    inbound_length: 3
    outbound_length: 3
    inbound_quantity: 5
    outbound_quantity: 5
    signature_type: 7
    bootstrap_timeout: 300
```

`expose` controls whether the address appears in public discovery and health
output. The local hostname file remains available while exposure is off.
Tunnel length accepts 0–7 hops, tunnel quantity accepts 1–16, the virtual port
accepts 1–65535, and the bootstrap timeout accepts 30–600 seconds. When an
`i2pd` binary is found, the server writes its dedicated configuration under
`CONFIG_DIR/i2p/` and uses the first installed packaged reseed certificate
directory read-only; otherwise, it connects to `sam_address` without managing
the external router.

## Identity and lifecycle

The I2P destination persists at `DATA_DIR/i2p/site/site-keys.dat` with mode
`0600`. Its public `.b32.i2p` hostname is written to
`DATA_DIR/i2p/site/hostname`; that file contains only the address and has mode
`0644`. The destination key is never regenerated automatically if it is
corrupt; a corrupt key is reported as an error so the existing identity is
never silently replaced.

The server starts the I2P provider asynchronously so tunnel building does not
delay the HTTP listener. Its lifecycle reports `disabled`, `no_provider`,
`starting`, `building`, `running`, or `error`. I2P failures do not stop the
clearnet service. `.b32.i2p` requests use plain HTTP semantics; the server does
not apply HTTPS redirects, HSTS, or secure-cookie flags to those requests.

See the [configuration guide](configuration.md) for the complete server
settings and [security guide](security.md) for overlay request handling.
