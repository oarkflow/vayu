module github.com/oarkflow/vayu/examples/all-features

go 1.27.5

require (
	github.com/oarkflow/authz v0.0.9
	github.com/oarkflow/vayu v0.0.0
	github.com/oarkflow/vayu/middlewares/authz v0.0.0
)

require (
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/oarkflow/vayu => ../..
	github.com/oarkflow/vayu/middlewares/authz => ../../middlewares/authz
)
