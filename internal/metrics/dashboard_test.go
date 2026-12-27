package metrics

import (
	"crypto/tls"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The dashboard must use only metrics that the relay has.
func TestDashboardUsesKnownMetrics(t *testing.T) {
	data, err := os.ReadFile("../../deploy/grafana/mxgate-dashboard.json")
	if err != nil {
		t.Fatal(err)
	}
	var dashboard struct {
		Panels []struct {
			Title   string
			Targets []struct{ Expr string }
		}
		Templating struct {
			List []struct{ Name, Definition string }
		}
	}
	if err := json.Unmarshal(data, &dashboard); err != nil {
		t.Fatal(err)
	}

	// A metric with labels has no family before its first value.
	s := New("test")
	s.Filter("spf", "tag")
	s.Check("spf", time.Now(), "pass")
	s.Upstream("mail.example.com:25", Connect, time.Now(), nil)
	s.ClientTLS(&tls.ConnectionState{})
	s.UpstreamTLS("mail.example.com:25", nil)
	families, err := s.registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	known := map[string]bool{}
	for _, f := range families {
		known[f.GetName()] = true
	}

	names := regexp.MustCompile(`mxgate_\w+`)
	check := func(user, query string) int {
		used := names.FindAllString(query, -1)
		for _, name := range used {
			family := strings.TrimSuffix(strings.TrimSuffix(name, "_bucket"), "_count")
			if !known[name] && !known[family] {
				t.Errorf("%s uses %s, and the relay has no such metric", user, name)
			}
		}
		return len(used)
	}

	inPanels, inVariables := 0, 0
	for _, p := range dashboard.Panels {
		for _, target := range p.Targets {
			inPanels += check("the panel "+p.Title, target.Expr)
		}
	}
	for _, v := range dashboard.Templating.List {
		inVariables += check("the variable "+v.Name, v.Definition)
	}
	if inPanels == 0 || inVariables == 0 {
		t.Errorf("found %d metrics in the panels and %d in the variables, want some in both", inPanels, inVariables)
	}
}
