#### System proxy
If the option useSystemProxy is checked, proxy information will be read from JVM_OPTS, or from the gravitee.yml file if JVM_OPTS is not set.

#### TLS
When the JWKS URL (or the revocation list URL) uses `https`, the server certificate is validated against the gateway's default JVM trust store.
If your identity provider uses a certificate signed by an internal CA, configure a trust store (PEM, JKS or PKCS#12, as a file path on the gateway or inline content) under `ssl.trustStore` (`revocationCheck.ssl.trustStore` for the revocation list).
A trust store file is read when the gateway first uses it: after replacing the file in place, restart the gateway (or change the path) for the new certificates to be used.
`ssl.trustAll` accepts any certificate without validating it. It is off by default, not recommended, and logs a warning when enabled.

#### Gateway keys
If the JWKS resolver is set to GATEWAY_KEYS then keys will be read from JVM_OPTS, or from the gravitee.yml file if JVM_OPTS is not set.

Examples: 
