package cmd

import (
	"encoding/json"
	"fmt"
	"io"

	"github.com/fatih/color"
	"github.com/spf13/cobra"
)

// Set at build time via ldflags
var (
	Version = "dev"
	Commit  = "unknown"
	Date    = "unknown"
)

var versionJSON bool

// versionInfo is the machine-readable shape emitted by `version --json`.
type versionInfo struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Date    string `json:"date"`
}

// runVersion writes the version information to w, as JSON when jsonOut is set.
func runVersion(w io.Writer, jsonOut bool) error {
	if jsonOut {
		b, err := json.Marshal(versionInfo{Version: Version, Commit: Commit, Date: Date})
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(w, string(b))
		return err
	}
	_, err := fmt.Fprintf(w, "%s %s (commit %s, built %s)\n",
		color.CyanString("trishul"),
		color.GreenString(Version),
		Commit,
		Date,
	)
	return err
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print Trishul version information",
	RunE: func(cmd *cobra.Command, args []string) error {
		return runVersion(cmd.OutOrStdout(), versionJSON)
	},
}

func init() {
	versionCmd.Flags().BoolVar(&versionJSON, "json", false, "print version information as JSON")
	rootCmd.AddCommand(versionCmd)
}
