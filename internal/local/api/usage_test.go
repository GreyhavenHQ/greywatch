package api

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/GreyhavenHQ/greywatch/internal/local/usage"
)

func TestUsage(t *testing.T) {
	cpu := time.Second
	e := newEnv(t, func(c *Config) {
		c.UsageName = "Greywatch"
		c.Usage = func() []usage.Sample {
			cpu += 100 * time.Millisecond
			return []usage.Sample{{Name: "Network extension", PID: 42, CPU: cpu, Mem: 1 << 20, At: time.Now()}}
		}
	})
	get := func() Usage {
		code, body := e.do(t, "GET", "/v1/usage", nil)
		var u Usage
		if err := json.Unmarshal(body, &u); code != 200 || err != nil {
			t.Fatalf("usage %d %s", code, body)
		}
		return u
	}
	u := get()
	if len(u.Processes) != 2 || u.Processes[0].Name != "Greywatch" || u.Processes[0].Mem == 0 ||
		u.Processes[1].PID != 42 || u.Processes[1].CPU != nil {
		t.Fatalf("first read: %+v", u)
	}
	time.Sleep(300 * time.Millisecond)
	u = get()
	if u.Processes[0].CPU == nil || u.Processes[1].CPU == nil || *u.Processes[1].CPU <= 0 {
		t.Fatalf("second read has no rates: %+v", u)
	}
}
