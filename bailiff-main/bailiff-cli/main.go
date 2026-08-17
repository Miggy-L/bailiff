package main

import (
	"github.com/Jonathan-Beltran/bailiff/bailiff-cli/cmd"
)

// All command wiring lives in the cmd package; main just hands control to the
// root cobra command.
func main() {
	cmd.Execute()
}
