package runner

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"testing"

	"github.com/GreyhavenHQ/greywatch/internal/local/ai/client"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/provider"
	"github.com/GreyhavenHQ/greywatch/internal/local/ai/tools"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The local catalog.
func localCatalog() *tools.Catalog {
	return tools.New(client.NewWithDialer("test", func(context.Context) (net.Conn, error) {
		return nil, errors.New("no API in this test")
	}))
}

// The tool definitions are sent on every model turn: keep them small.
func TestToolDefsAreCompact(t *testing.T) {
	cat := localCatalog()
	names := map[string]bool{}
	for _, tl := range cat.Tools() {
		names[tl.Name] = true
		// ContentTools and the catalog's flag agree.
		assert.Equal(t, tl.Content, slices.Contains(ContentTools, tl.Name), tl.Name)
		assert.Equal(t, tl.ContentParams, ContentParams[tl.Name], tl.Name)
		_, brief := toolBriefs[tl.Name]
		assert.True(t, brief, "%s has no brief", tl.Name)
	}
	for name := range toolBriefs {
		assert.True(t, names[name], "toolBriefs names %s, which is not a catalog tool", name)
	}

	defs, offered := (&Runner{Tools: cat}).toolDefs(Spec{AllowContent: true})
	all, err := json.Marshal(defs)
	require.NoError(t, err)
	// 10_000 before the agent session tools,
	// 11_500 before the session timeline, 12_000 before the key
	// exchange tool.
	assert.Less(t, len(all), 13_000)
	assert.True(t, offered["get_conversation"])
	for _, d := range defs {
		props, _ := d.Parameters["properties"].(map[string]any)
		for name, p := range props {
			if plainParams[name] {
				assert.NotContains(t, p, "description", "%s.%s", d.Name, name)
			}
		}
	}

	timelineProps := func(defs []provider.ToolDef) map[string]any {
		for _, d := range defs {
			if d.Name == "get_session_timeline" {
				p, _ := d.Parameters["properties"].(map[string]any)
				return p
			}
		}
		t.Fatal("no get_session_timeline")
		return nil
	}
	assert.Contains(t, timelineProps(defs), "content")

	defs, offered = (&Runner{Tools: cat}).toolDefs(Spec{})
	for _, d := range defs {
		assert.NotContains(t, ContentTools, d.Name, "content off: no content tools")
	}
	assert.False(t, offered["search_conversations"])
	// The timeline stays, without its content switch.
	assert.True(t, offered["get_session_timeline"])
	assert.NotContains(t, timelineProps(defs), "content")
}
