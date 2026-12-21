module salpaudit/poc

go 1.26.0

require github.com/w3743/salp v0.0.0

require (
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/w3743/salp => ../..
