module github.com/docker/secrets-engine/client

go 1.26.11

// This `replace` is only for CI to function.
// The correct version will get resolved from below when this module is
// retrieved using `go get`.
replace github.com/docker/secrets-engine/secrets => ../secrets

require (
	github.com/docker/secrets-engine/secrets v1.0.0
	github.com/stretchr/testify v1.12.1
	golang.org/x/mod v0.41.0
	google.golang.org/protobuf v1.36.11
)

require go.yaml.in/yaml/v3 v3.0.5 // indirect
