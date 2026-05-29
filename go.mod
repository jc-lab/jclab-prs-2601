module github.com/jc-lab/jclab-prs-2601

go 1.18

require (
	github.com/stretchr/testify v1.11.1
	go.bryk.io/miracl v0.0.0-00010101000000-000000000000
)

replace go.bryk.io/miracl => github.com/jclab-joseph/miracl-go v0.6.2-0.20260529091004-0f622b4dfdc3

require (
	github.com/davecgh/go-spew v1.1.1 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
)
