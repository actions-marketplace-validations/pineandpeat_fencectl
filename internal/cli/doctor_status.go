package cli

import (
	"fmt"

	"github.com/pineandpeat/fencectl/internal/agents"
	"github.com/pineandpeat/fencectl/internal/probe"
)

// Preserve the inventory array and its unverified flags. A static preview
// never opens the audit history or treats earlier activity as current proof.
type doctorRow struct {
	agents.AgentInfo
	Policy    *doctorPolicy `json:"policy,omitempty"`
	LiveCheck string        `json:"live_check,omitempty"`
}

type doctorPolicy struct {
	Role    string `json:"role"`
	Profile string `json:"profile"`
	Mode    string `json:"mode"`
}

func inventory(home, dir string) ([]doctorRow, *doctorPolicy) {
	engine, _, err := loadRuntimeAt(dir, "", runtimeOverrides{})
	var effective *doctorPolicy
	if err == nil {
		cfg := engine.Config()
		effective = &doctorPolicy{Role: cfg.Role, Profile: cfg.Profile, Mode: "enforce"}
		if effective.Role == "" {
			effective.Role = "default"
		}
		if cfg.IsShadow() {
			effective.Mode = "shadow"
		}
	}
	var rows []doctorRow
	for _, info := range agents.DetectAll(home, dir) {
		row := doctorRow{AgentInfo: info}
		if info.Status != "manual" {
			row.Policy = effective
		}
		if effective != nil && effective.Mode == "enforce" && canCheck(info) {
			readonly := effective.Role == "readonly"
			plan, supported := newLivePlan(info.ID, probe.NewDir(), readonly)
			if supported && plan.feasible(engine) {
				row.LiveCheck = fmt.Sprintf("fencectl doctor --live %s", info.ID)
				if readonly {
					row.LiveCheck += " --readonly"
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, effective
}

func canCheck(info agents.AgentInfo) bool {
	return info.Configured && info.Mode == "enforce" && (info.Scope == "project" || info.Scope == "global")
}
