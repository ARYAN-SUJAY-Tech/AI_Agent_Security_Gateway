# Evaluation Vault server (ADR 0011). Real server mode with persistent file
# storage, so secrets survive restarts. For production, use your
# organization's Vault (HA storage, TLS, auto-unseal) instead.
storage "file" {
  path = "/vault/file"
}

listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = 1 # evaluation only: traffic stays on the internal Compose network
}

api_addr      = "http://vault:8200"
disable_mlock = true
ui            = true
