package main

import (
	"fmt"

	"github.com/DataDog/KubeHound/pkg/cmd"
	"github.com/DataDog/KubeHound/pkg/report"
	"github.com/DataDog/KubeHound/pkg/telemetry/log"
	"github.com/spf13/cobra"
)

var (
	reportOutput string
	reportJSON   bool
)

var reportCmd = &cobra.Command{
	Use:   "report",
	Short: "Generate a self-contained HTML report from the graph",
	Long:  `Query the JanusGraph backend and write a self-contained static HTML attack-path report (KPIs, attack topology, vectors, and top critical chains). With --json, write the machine-readable JSON model instead.`,
	PreRunE: func(cobraCmd *cobra.Command, args []string) error {
		return cmd.InitializeKubehoundConfig(cobraCmd.Context(), cfgFile, true, false)
	},
	RunE: func(cobraCmd *cobra.Command, args []string) error {
		l := log.Logger(cobraCmd.Context())

		// The report reads from the graph backend; spawn it if not already up.
		if !skipBackend {
			if err := runBackend(cobraCmd.Context()); err != nil {
				return err
			}
		}

		khCfg, err := cmd.GetConfig()
		if err != nil {
			return fmt.Errorf("get config: %w", err)
		}

		path, err := report.Generate(cobraCmd.Context(), khCfg, reportOutput, reportJSON)
		if err != nil {
			return fmt.Errorf("generate report: %w", err)
		}

		l.Info("KubeHound report written", log.String("path", path))

		return nil
	},
	SilenceUsage:  true,
	SilenceErrors: true,
}

func init() {
	reportCmd.Flags().StringVarP(&reportOutput, "output", "o", report.DefaultOutputPath, "Output path for the report")
	reportCmd.Flags().BoolVar(&reportJSON, "json", false, "Write the machine-readable JSON model instead of the HTML report")
	rootCmd.AddCommand(reportCmd)
}
