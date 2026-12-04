module github.com/docker/secrets-engine/store

go 1.26.11

// This `replace` is only for CI to function.
// The correct version will get resolved from below when this module is
// retrieved using `go get`.
replace github.com/docker/secrets-engine/secrets => ../secrets

require (
	filippo.io/age v1.3.1
	github.com/danieljoos/wincred v1.2.3
	github.com/docker/secrets-engine/secrets v1.0.0
	github.com/godbus/dbus/v5 v5.1.0
	github.com/stretchr/testify v1.12.1
	golang.org/x/crypto v0.52.0
	golang.org/x/sys v0.46.0
)

require (
	filippo.io/edwards25519 v1.1.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
)
