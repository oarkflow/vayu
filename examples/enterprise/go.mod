module github.com/oarkflow/vayu/examples/enterprise

go 1.27.5

require (
	github.com/oarkflow/authz v0.0.9
	github.com/oarkflow/template v0.0.4
	github.com/oarkflow/vayu v0.0.0
	github.com/oarkflow/vayu/middlewares/authz v0.0.0
)

require (
	github.com/oarkflow/convert v0.0.6 // indirect
	github.com/oarkflow/interpreter v0.0.13 // indirect
	github.com/oarkflow/spl v0.0.10 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)

replace (
	github.com/oarkflow/vayu => ../..
	github.com/oarkflow/vayu/middlewares/authz => ../../middlewares/authz
)
