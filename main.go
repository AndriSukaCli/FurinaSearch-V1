// main.go
package main

import (
	"fmt"
	"os"

	"FurinaSearch/cmd"
	"FurinaSearch/utils"
)

func main() {
	// Initialize the CLI application
	defer handlePanic()

	// Execute the root command
	cmd.Execute()
}

func handlePanic() {
	if r := recover(); r != nil {
		utils.PrintError(fmt.Errorf("panic occurred: %v", r))
		os.Exit(1)
	}
}

func init() {
	// Set up CLI configuration
	configureApp()
}

func configureApp() {
	// Set custom help template
	cmd.RootCmd.SetHelpTemplate(`{{with (or .Long .Short)}}{{. | trimTrailingWhitespaces}}
{{end}}{{if or .Runnable .HasSubCommands}}{{.UsageString}}{{end}}`)

	// Customize the usage display
	cmd.RootCmd.SetUsageFunc(func(c *cmd.Command) error {
		fmt.Printf("Usage:\n  %s\n\n", c.UseLine())
		fmt.Printf("Available Commands:\n")
		for _, subCmd := range c.Commands() {
			if subCmd.IsAvailableCommand() {
				fmt.Printf("  %-15s %s\n", subCmd.Name(), subCmd.Short)
			}
		}
		return nil
	})

	// Set version information
	cmd.RootCmd.Version = "1.0.0"
	cmd.RootCmd.Flags().BoolP("version", "V", false, "Show version information")

	// Add custom completions
	cmd.RootCmd.ValidArgsFunction = func(cmd *cmd.Command, args []string, toComplete string) ([]string, cmd.ShellCompDirective) {
		return nil, cmd.ShellCompDirectiveNoFileComp
	}
}

// Additional helper functions

func showVersion() {
	fmt.Printf("FurinaSearch v%s\n", cmd.RootCmd.Version)
	fmt.Println("Copyright 2023 FurinaSearch Development Team")
	os.Exit(0)
}

func checkErr(err error) {
	if err != nil {
		utils.PrintError(err)
		os.Exit(1)
	}
}
