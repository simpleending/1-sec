package main

// ---------------------------------------------------------------------------
// main.go — command dispatcher for the 1SEC CLI
//
// This file is intentionally slim. All command implementations live in
// their own files (cmd_*.go). Shared helpers are in helpers.go, http.go,
// output.go, and banner.go.
// ---------------------------------------------------------------------------

import (
	"fmt"
	"os"

	"github.com/1sec-project/1sec/internal/core"
	"github.com/1sec-project/1sec/internal/installownership"
)

var (
	version   = "0.7.0"
	commit    = "dev"
	buildDate = "unknown"
)

func main() {
	// Keep every runtime surface aligned with the ldflag-injected CLI version.
	core.Version = version

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "uninstall":
			cmdUninstall(os.Args[2:])
			return
		case "__managed-install-capability":
			if installownership.Supported() && len(os.Args) == 2 {
				fmt.Println("1sec-managed-install-v1")
				return
			}
			os.Exit(1)
		case "__managed-install-v1":
			cmdManagedInstall(os.Args[2:])
			return
		case "--version", "-V":
			printVersion(os.Stdout)
			os.Exit(0)
		case "--help", "-h", "help":
			if len(os.Args) >= 3 {
				if os.Args[2] == "uninstall" {
					cmdUninstall([]string{"--help"})
				} else {
					cmdHelp(os.Args[2])
				}
			} else {
				printUsage(os.Stdout)
			}
			os.Exit(0)
		}
	}

	if len(os.Args) < 2 {
		printUsage(os.Stdout)
		os.Exit(0)
	}

	subcmd := os.Args[1]
	args := os.Args[2:]

	// Handle -h / --help appended to any subcommand
	for _, a := range args {
		if a == "-h" || a == "--help" {
			cmdHelp(subcmd)
			os.Exit(0)
		}
	}

	// Only commands that own a running engine or collector participate.
	// Archive binaries and existing untracked installations keep stock behavior.
	switch subcmd {
	case "up", "collect", "audit-collector":
		release, err := installownership.RuntimeLease()
		if err != nil {
			errorf("managed installation: %v", err)
		}
		defer release()
	}

	showUpdateNotice(subcmd, args)

	switch subcmd {
	case "up":
		cmdUp(args)
	case "exposure":
		cmdExposure(args)
	case "status":
		cmdStatus(args)
	case "alerts":
		cmdAlerts(args)
	case "scan":
		cmdScan(args)
	case "modules":
		cmdModules(args)
	case "config":
		cmdConfig(args)
	case "check":
		cmdCheck(args)
	case "update":
		cmdUpdate(args)
	case "stop":
		cmdStop(args)
	case "docker":
		cmdDocker(args)
	case "init":
		cmdInit(args)
	case "logs":
		cmdLogs(args)
	case "events":
		cmdEvents(args)
	case "export":
		cmdExport(args)
	case "profile":
		cmdProfile(args)
	case "agent":
		if err := cmdAgent(args, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "1sec agent:", err)
			os.Exit(1)
		}
	case "protect":
		if err := cmdProtect(args, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "1sec protect:", err)
			os.Exit(1)
		}
	case "self-test":
		if err := cmdSelfTest(args, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "1sec self-test:", err)
			os.Exit(1)
		}
	case "dashboard":
		cmdDashboard(args)
	case "console":
		if err := runConsole(args); err != nil {
			fmt.Fprintln(os.Stderr, "1sec console:", err)
			os.Exit(1)
		}
	case "completions":
		cmdCompletions(args)
	case "version":
		if versionJSONRequested(args) {
			if err := printVersionJSON(os.Stdout, version, commit, buildDate); err != nil {
				fmt.Fprintln(os.Stderr, "1sec version: could not write build identity:", err)
				os.Exit(1)
			}
		} else {
			printVersion(os.Stdout)
		}
		os.Exit(0)
	case "correlator":
		cmdCorrelator(args)
	case "threats":
		cmdThreats(args)
	case "rust":
		cmdRust(args)
	case "enforce":
		cmdEnforce(args)
	case "collect":
		cmdCollect(args)
	case "archive":
		cmdArchive(args)
	case "audit-collector":
		cmdAuditCollector(args)
	case "setup":
		cmdSetup(args)
	case "doctor":
		cmdDoctor(args)
	default:
		fmt.Fprintf(os.Stderr, red("error: ")+"unknown command %q\n\n", subcmd)
		if s := suggest(subcmd); s != "" {
			fmt.Fprintf(os.Stderr, "       Did you mean %s?\n\n", bold(s))
		}
		printUsage(os.Stderr)
		os.Exit(1)
	}
}
