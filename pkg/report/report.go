package report

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"html/template"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DataDog/KubeHound/pkg/config"
	"github.com/DataDog/KubeHound/pkg/telemetry/log"
)

//go:embed templates/report.html.tmpl
var htmlTemplate string

//go:embed templates/report.css
var cssAsset string

//go:embed templates/report.js
var jsAsset string

// DefaultOutputPath is the report filename written in the working directory.
const DefaultOutputPath = "kubehound-report.html"

// templateData is the payload passed to the HTML template. The model is embedded as
// JSON so the client-side script can filter without a server.
type templateData struct {
	Model     *Model
	ModelJSON template.JS
	CSS       template.CSS
	JS        template.JS
}

// Generate queries the JanusGraph backend and writes the report to outputPath: a
// self-contained HTML file by default, or the machine-readable JSON model alone when
// jsonOnly is set (outputPath's extension is swapped to .json in that case). It
// returns the absolute path of the file written.
func Generate(ctx context.Context, khCfg *config.KubehoundConfig, outputPath string, jsonOnly bool) (string, error) {
	if outputPath == "" {
		outputPath = DefaultOutputPath
	}

	client, err := newGremlinClient(khCfg.JanusGraph.URL, khCfg.JanusGraph.ConnectionTimeout)
	if err != nil {
		return "", err
	}
	if err := client.ping(ctx); err != nil {
		return "", fmt.Errorf("janusgraph not reachable at %s (is the backend running?): %w", khCfg.JanusGraph.URL, err)
	}

	model, err := buildModel(ctx, client, khCfg.Dynamic.Cluster.Name)
	if err != nil {
		return "", err
	}
	model.GeneratedAt = time.Now().UTC().Format("2006-01-02 15:04 UTC")

	if jsonOnly {
		jsonPath := jsonOutputPath(outputPath)
		jsonBytes, err := json.MarshalIndent(model, "", "  ")
		if err != nil {
			return "", fmt.Errorf("marshal model json: %w", err)
		}
		if err := os.WriteFile(jsonPath, jsonBytes, 0o644); err != nil { //nolint:gosec // report is meant to be shared/opened by others, not secret

			return "", fmt.Errorf("write json report: %w", err)
		}

		return absPath(ctx, jsonPath), nil
	}

	html, err := render(model)
	if err != nil {
		return "", err
	}

	if err := os.WriteFile(outputPath, html, 0o644); err != nil { //nolint:gosec // report is meant to be shared/opened by others, not secret

		return "", fmt.Errorf("write report: %w", err)
	}

	return absPath(ctx, outputPath), nil
}

// absPath resolves path to an absolute one, falling back to the relative path (with a
// warning) if that fails — e.g. an unreadable cwd shouldn't fail an otherwise-successful
// report write.
func absPath(ctx context.Context, path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		log.Logger(ctx).Warn("Could not resolve absolute report path, returning relative path", log.ErrorField(err))

		return path
	}

	return abs
}

// jsonOutputPath derives the machine-readable sibling of the HTML report path,
// e.g. "kubehound-report.html" -> "kubehound-report.json".
func jsonOutputPath(htmlPath string) string {
	ext := filepath.Ext(htmlPath)
	if ext == "" {
		return htmlPath + ".json"
	}

	return strings.TrimSuffix(htmlPath, ext) + ".json"
}

// render assembles the self-contained HTML from the model and embedded assets.
func render(model *Model) ([]byte, error) {
	modelJSON, err := json.Marshal(model)
	if err != nil {
		return nil, fmt.Errorf("marshal model: %w", err)
	}

	tmpl, err := template.New("report").Parse(htmlTemplate)
	if err != nil {
		return nil, fmt.Errorf("parse template: %w", err)
	}

	// json.Marshal HTML-escapes '<', '>' and '&' by default, so a cluster resource name
	// containing "</script>" can't break out of the inline <script> tag below even
	// though these are marked as trusted (unescaped) template content.
	var buf bytes.Buffer
	data := templateData{
		Model:     model,
		ModelJSON: template.JS(modelJSON), //nolint:gosec // see comment above; CSS/JS assets are embedded, not user input
		CSS:       template.CSS(cssAsset), //nolint:gosec // embedded build-time asset, not user input
		JS:        template.JS(jsAsset),   //nolint:gosec // embedded build-time asset, not user input
	}
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("execute template: %w", err)
	}

	return buf.Bytes(), nil
}
