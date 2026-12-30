# Test fixtures (unit tests only)

`rdp-test-cert.der` and `rdp-test-key.der` are a self-signed RSA-2048 certificate
(CN and SAN `rdp.signalbench.sigre.xyz`) and its PKCS#8 key, made with openssl for
`src/techniques/rdp.rs`'s in-process TLS test: a TLS 1.2-only `tokio_rustls`
acceptor standing in for the sinkhole's RDP service, so `attempt()` is tested end
to end (X.224, TLS, CredSSP). They are compiled only into `cargo test` builds
(`include_bytes!` inside `#[cfg(test)]`), never into a release binary, are
trusted by nothing, and protect nothing.
