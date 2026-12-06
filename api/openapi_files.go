package api

import _ "embed"

//go:embed openapi.json
var OpenAPIDocJSON []byte

//go:embed openapi.yaml
var OpenAPIDocYAML []byte
