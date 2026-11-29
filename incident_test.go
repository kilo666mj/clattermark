package main

import (
	"regexp"
	"strings"
	"testing"

	"github.com/kilo666mj/clattermark/keydb"
)

func TestIncidentRuleRejectsNegativeMinEvents(t *testing.T) {
	cfg := IncidentAggregationConfig{
		Enabled: true, QuietSeconds: 900, ReminderEvery: 25,
		Rules: []IncidentRule{{Name: "dns", Title: "DNS incident", Patterns: []string{`timeout`}, MinEvents: -1}},
	}
	if _, err := newIncidentAggregator(cfg, &keydb.Keydb{}, &notificationClient{}, "", nil); err == nil || !strings.Contains(err.Error(), "min_events") {
		t.Fatalf("negative min_events error = %v", err)
	}
}

func TestIncidentNotificationTitles(t *testing.T) {
	rule := &compiledIncidentRule{IncidentRule: IncidentRule{Name: "dns", Title: "DNS incident", MinEvents: 3}}
	tests := []struct {
		update      keydb.IncidentUpdate
		title       string
		wantSummary string
	}{
		{keydb.IncidentUpdate{Count: 1, Opening: true}, "DNS incident", "sample"},
		{keydb.IncidentUpdate{Count: 3, Opening: true}, "DNS incident", "3 related events since"},
		{keydb.IncidentUpdate{Count: 28}, "DNS incident update", "28 related events since"},
	}
	for _, tt := range tests {
		card, _ := incidentNotification(rule, tt.update, nil, "sample")
		if card.Title != tt.title || !strings.HasPrefix(card.Summary, tt.wantSummary) {
			t.Errorf("update %+v: title %q summary %q", tt.update, card.Title, card.Summary)
		}
	}
}

func TestIncidentAggregatorRequiresDependencies(t *testing.T) {
	cfg := IncidentAggregationConfig{
		Enabled: true, QuietSeconds: 900, ReminderEvery: 25,
		Rules: []IncidentRule{{Name: "dns", Title: "DNS incident", Patterns: []string{`timeout`}}},
	}
	aggregator, err := newIncidentAggregator(cfg, nil, nil, "", nil)
	if err == nil || aggregator != nil {
		t.Fatal("enabled aggregator accepted missing dependencies")
	}
	cfg.Enabled = false
	aggregator, err = newIncidentAggregator(cfg, nil, nil, "", nil)
	if err != nil || aggregator == nil {
		t.Fatalf("disabled aggregator: %v", err)
	}
}

func TestIncidentRulesMatchOnlyConfiguredSymptoms(t *testing.T) {
	cfg := IncidentAggregationConfig{
		Enabled: true, QuietSeconds: 900, ReminderEvery: 25,
		Rules: []IncidentRule{{Name: "dns", Title: "DNS incident", Patterns: []string{`(?i)temporary failure in name resolution`, `(?i)lookup .*: i/o timeout`}}},
	}
	aggregator := &incidentAggregator{cfg: cfg}
	for _, rule := range cfg.Rules {
		compiled := compiledIncidentRule{IncidentRule: rule}
		for _, pattern := range rule.Patterns {
			re, err := regexp.Compile(pattern)
			if err != nil {
				t.Fatal(err)
			}
			compiled.patterns = append(compiled.patterns, re)
		}
		aggregator.rules = append(aggregator.rules, compiled)
	}
	tests := []struct {
		text string
		want bool
	}{
		{`policy sync: lookup api.example.com on 127.0.0.1:53: i/o timeout`, true},
		{`Failed to connect (getaddrinfo: Temporary failure in name resolution)`, true},
		{`container startup failed`, false},
		{`authentication failure`, false},
	}
	for _, tt := range tests {
		matched := aggregator.Match("", map[string]string{"text": tt.text}) != nil
		if matched != tt.want {
			t.Errorf("Match(%q) = %v, want %v", tt.text, matched, tt.want)
		}
	}
}
