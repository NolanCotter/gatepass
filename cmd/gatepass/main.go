package main

import (
	"context"
	"fmt"
	"os"

	"github.com/NolanCotter/gatepass/internal/app"
)

func main() {
	if err := app.New().ExecuteContext(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "gatepass:", err)
		os.Exit(app.ExitCode(err))
	}
}
