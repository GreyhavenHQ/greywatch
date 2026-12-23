package convo

import "github.com/GreyhavenHQ/greywatch/internal/greyproxy/dissector"

// Uncut returns turns with every displayed string replaced by its uncut source
// and the *Full carriers cleared — the form that gets stored.
//
// The display budget (maxTurnChars) exists for a renderer. Cutting before
// storing would make the stored transcript the shortened one, which costs two
// things that matter: the search index would be capped at what the transcript
// happens to show, and a hit landing past the cut could no longer be
// re-windowed around the match.
//
// Fit is the inverse, applied at render time.
func Uncut(turns []Turn) []Turn {
	if len(turns) == 0 {
		return nil
	}
	out := make([]Turn, len(turns))
	for i, t := range turns {
		t.Text, t.TextFull = full(t.Text, t.TextFull), ""
		if len(t.Tools) > 0 {
			tools := make([]ToolCall, len(t.Tools))
			for j, tc := range t.Tools {
				tc.Summary, tc.SummaryFull = full(tc.Summary, tc.SummaryFull), ""
				tc.Input, tc.InputFull = full(tc.Input, tc.InputFull), ""
				tc.Result, tc.ResultFull = full(tc.Result, tc.ResultFull), ""
				tools[j] = tc
			}
			t.Tools = tools
		}
		out[i] = t
	}
	return out
}

// Fit applies the display budget to uncut turns, restoring the *Full carriers
// for anything it cuts. Fit(Uncut(t)) reproduces t.
//
// Thinking has no carrier (it is never re-windowed, and a reasoning model's
// chain of thought would double the payload), so it is cut without one — the
// same asymmetry messageToTurn has.
func Fit(turns []Turn) []Turn {
	if len(turns) == 0 {
		return nil
	}
	out := make([]Turn, len(turns))
	for i, t := range turns {
		t.Text, t.TextFull = truncateKeep(t.Text, maxTurnChars)
		t.Thinking = truncate(t.Thinking, maxTurnChars)
		if len(t.Tools) > 0 {
			tools := make([]ToolCall, len(t.Tools))
			for j, tc := range t.Tools {
				tc.Summary, tc.SummaryFull = truncateKeep(tc.Summary, maxTurnChars)
				// The tool input keeps the dissector's larger cap, so a full shell
				// command survives; the dissector already bounds it.
				tc.Input, tc.InputFull = truncateKeep(tc.Input, dissector.MaxToolInput)
				tc.Result, tc.ResultFull = truncateKeep(tc.Result, maxTurnChars)
				tools[j] = tc
			}
			t.Tools = tools
		}
		out[i] = t
	}
	return out
}
