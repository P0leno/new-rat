package main

import _ "embed"

//go:embed payload.dll
var payload []byte

//go:embed config.dat
var configDat []byte
