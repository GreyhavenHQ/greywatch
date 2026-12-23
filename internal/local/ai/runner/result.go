package runner

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Result is the structured answer of a run. The model returns it as the input
// of the submit_result tool; the UI renders it (Markdown escaped, no HTML).
type Result struct {
	Title     string    `json:"title"`
	SummaryMD string    `json:"summary_md"`
	Findings  []Finding `json:"findings"`
	Tables    []Table   `json:"tables"`
	Charts    []Chart   `json:"charts"`
	// Coverage is filled by the runner, never by the model.
	Coverage Coverage `json:"coverage"`
}

type Finding struct {
	Severity string     `json:"severity"` // info | warning | critical
	Title    string     `json:"title"`
	DetailMD string     `json:"detail_md"`
	Evidence []Evidence `json:"evidence"`
}

// Evidence points at an object a tool returned in this run.
// Kind is network_event | http_event | file_event |
// conversation | file_read. ID is "<day>/<id>" for an event, the
// conversation_id for a conversation, and the file path for a file read.
type Evidence struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	// EndpointID and Provider locate a conversation (its API key needs both).
	// Unused, always empty.
	EndpointID string `json:"endpoint_id,omitempty"`
	Provider   string `json:"provider,omitempty"`
}

type Table struct {
	Title   string   `json:"title"`
	Columns []string `json:"columns"`
	Rows    [][]any  `json:"rows"`
}

type Chart struct {
	Title  string   `json:"title"`
	Type   string   `json:"type"` // line | bar
	X      string   `json:"x"`    // label of the x axis
	Series []Series `json:"series"`
}

type Series struct {
	Name   string       `json:"name"`
	Points []ChartPoint `json:"points"`
}

// ChartPoint is one x/y value. X is a label (a time bucket or a category).
type ChartPoint struct {
	X string  `json:"x"`
	Y float64 `json:"y"`
}

// Coverage tells a reader what the run saw and where it stopped short.
type Coverage struct {
	ToolCalls       int  `json:"tool_calls"`
	SealedItems     int  `json:"sealed_items"`
	TruncatedResult bool `json:"truncated_results"`
	DroppedEvidence int  `json:"dropped_evidence"`
	ContentAllowed  bool `json:"content_allowed"`
}

var (
	severities   = []string{"info", "warning", "critical"}
	chartTypes   = []string{"line", "bar"}
	evidenceKind = []string{"network_event", "http_event", "file_event", "conversation", "file_read"}
)

const (
	maxFindings = 50
	maxTables   = 10
	maxRows     = 200
	maxCharts   = 6
	maxPoints   = 1000
	maxTextLen  = 20000
)

// resultSchema is the submit_result parameters schema.
var resultSchema = map[string]any{
	"type":                 "object",
	"additionalProperties": false,
	"required":             []string{"title", "summary_md"},
	"properties": map[string]any{
		"title":      map[string]any{"type": "string", "description": "Short title of the answer."},
		"summary_md": map[string]any{"type": "string", "description": "The answer in Markdown. Plain Markdown only, no HTML."},
		"findings": map[string]any{
			"type": "array", "maxItems": maxFindings,
			"items": map[string]any{
				"type": "object", "additionalProperties": false,
				"required": []string{"severity", "title"},
				"properties": map[string]any{
					"severity":  map[string]any{"type": "string", "enum": severities},
					"title":     map[string]any{"type": "string"},
					"detail_md": map[string]any{"type": "string"},
					"evidence": map[string]any{
						"type": "array",
						// Local ids, no endpoint_id or provider.
						"description": `Objects that support the finding. Use only IDs that a tool returned in this run: "<day>/<id>" for an event, the conversation_id for a conversation, the path for a file read.`,
						"items": map[string]any{
							"type": "object", "additionalProperties": false,
							"required": []string{"kind", "id"},
							"properties": map[string]any{
								"kind": map[string]any{"type": "string", "enum": evidenceKind},
								"id":   map[string]any{"type": "string"},
							},
						},
					},
				},
			},
		},
		"tables": map[string]any{
			"type": "array", "maxItems": maxTables,
			"items": map[string]any{
				"type": "object", "additionalProperties": false,
				"required": []string{"columns", "rows"},
				"properties": map[string]any{
					"title":   map[string]any{"type": "string"},
					"columns": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"rows": map[string]any{"type": "array", "maxItems": maxRows, "items": map[string]any{
						"type": "array", "items": map[string]any{"type": []string{"string", "number", "boolean", "null"}},
					}},
				},
			},
		},
		"charts": map[string]any{
			"type": "array", "maxItems": maxCharts,
			"items": map[string]any{
				"type": "object", "additionalProperties": false,
				"required": []string{"type", "series"},
				"properties": map[string]any{
					"title": map[string]any{"type": "string"},
					"type":  map[string]any{"type": "string", "enum": chartTypes},
					"x":     map[string]any{"type": "string"},
					"series": map[string]any{"type": "array", "items": map[string]any{
						"type": "object", "additionalProperties": false,
						"required": []string{"name", "points"},
						"properties": map[string]any{
							"name": map[string]any{"type": "string"},
							"points": map[string]any{"type": "array", "items": map[string]any{
								"type": "object", "additionalProperties": false,
								"required": []string{"x", "y"},
								"properties": map[string]any{
									"x": map[string]any{"type": "string"},
									"y": map[string]any{"type": "number"},
								},
							}},
						},
					}},
				},
			},
		},
	},
}

// parseResult validates submit_result input. The error text goes back to the
// model, so it names the field to fix.
func parseResult(raw string) (Result, error) {
	var r Result
	dec := json.NewDecoder(strings.NewReader(raw))
	if err := dec.Decode(&r); err != nil {
		return r, fmt.Errorf("arguments are not valid JSON for the result schema: %v", err)
	}
	r.Coverage = Coverage{}
	if strings.TrimSpace(r.Title) == "" || strings.TrimSpace(r.SummaryMD) == "" {
		return r, errors.New("title and summary_md are required")
	}
	if len(r.SummaryMD) > maxTextLen {
		return r, fmt.Errorf("summary_md is longer than %d characters", maxTextLen)
	}
	if len(r.Findings) > maxFindings || len(r.Tables) > maxTables || len(r.Charts) > maxCharts {
		return r, fmt.Errorf("at most %d findings, %d tables, and %d charts", maxFindings, maxTables, maxCharts)
	}
	for i, f := range r.Findings {
		if !slices.Contains(severities, f.Severity) {
			return r, fmt.Errorf("findings[%d].severity must be info, warning, or critical", i)
		}
		for j, e := range f.Evidence {
			if !slices.Contains(evidenceKind, e.Kind) || e.ID == "" {
				return r, fmt.Errorf("findings[%d].evidence[%d] needs a valid kind and id", i, j)
			}
		}
	}
	for i, t := range r.Tables {
		if len(t.Rows) > maxRows {
			return r, fmt.Errorf("tables[%d] has more than %d rows", i, maxRows)
		}
		for j, row := range t.Rows {
			if len(row) != len(t.Columns) {
				return r, fmt.Errorf("tables[%d].rows[%d] has %d cells for %d columns", i, j, len(row), len(t.Columns))
			}
			for _, cell := range row {
				switch cell.(type) {
				case string, float64, bool, nil:
				default:
					return r, fmt.Errorf("tables[%d].rows[%d] cells must be strings, numbers, booleans, or null", i, j)
				}
			}
		}
	}
	for i, c := range r.Charts {
		if !slices.Contains(chartTypes, c.Type) {
			return r, fmt.Errorf("charts[%d].type must be line or bar", i)
		}
		n := 0
		for _, s := range c.Series {
			n += len(s.Points)
		}
		if n > maxPoints {
			return r, fmt.Errorf("charts[%d] has more than %d points", i, maxPoints)
		}
	}
	return r, nil
}
