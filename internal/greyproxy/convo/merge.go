package convo

import "strings"

// MergeByID folds each turn into the earlier turn with the same ID: one
// provider message whose content arrived in more than one call (claude.ai
// ends a stream mid-reply and the client resumes it in a new call). The
// merged turn stays where the message first appeared. Turns without an ID
// are kept as they are.
//
// Text: the later copy usually holds the earlier text plus what came after
// (a snapshot that grew), so the longer one wins; otherwise the later text is
// appended. Tools: appended unless the same call is already there.
func MergeByID(turns []Turn) []Turn {
	out := make([]Turn, 0, len(turns))
	at := map[string]int{}
	for _, t := range turns {
		if t.ID == "" {
			out = append(out, t)
			continue
		}
		i, ok := at[t.ID]
		if !ok {
			at[t.ID] = len(out)
			out = append(out, t)
			continue
		}
		out[i] = mergeTurn(out[i], t)
	}
	return out
}

func mergeTurn(a, b Turn) Turn {
	full := mergeText(uncut(a.Text, a.TextFull), uncut(b.Text, b.TextFull))
	a.Text, a.TextFull = truncateKeep(full, maxTurnChars)
	a.Thinking = mergeText(a.Thinking, b.Thinking)
	for _, tb := range b.Tools {
		dup := false
		for _, ta := range a.Tools {
			if ta.Name == tb.Name && ta.Input == tb.Input && ta.Result == tb.Result {
				dup = true
				break
			}
		}
		if !dup {
			a.Tools = append(a.Tools, tb)
		}
	}
	return a
}

func uncut(shown, full string) string {
	if full != "" {
		return full
	}
	return shown
}

// mergeText joins two copies of one message's text: a grown snapshot
// replaces its prefix, anything else is appended.
func mergeText(a, b string) string {
	switch {
	case b == "" || strings.HasPrefix(a, b):
		return a
	case a == "" || strings.HasPrefix(b, a):
		return b
	}
	return a + "\n" + b
}
