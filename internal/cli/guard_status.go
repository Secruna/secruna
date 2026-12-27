// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/secruna/secruna/internal/controlclient"
	"github.com/secruna/secruna/internal/guard"
	"github.com/secruna/secruna/internal/guard/apply"
	"github.com/secruna/secruna/internal/guard/compile"
	"github.com/secruna/secruna/internal/guard/doctor"
	"github.com/secruna/secruna/internal/guard/eventlog"
	"github.com/secruna/secruna/internal/guard/selfprotect"
	"github.com/secruna/secruna/internal/guard/state"
	"github.com/secruna/secruna/pkg/event"
	"github.com/secruna/secruna/pkg/policy"
	"github.com/secruna/secruna/pkg/policy/bundle"
	"github.com/secruna/secruna/pkg/schema"
)

// newGuardStatus is secruna guard status [--json] [--limits] (guard-runtime §13.1, ux §2.5): local
// state only, with the tamper check; exit 1 when an installed client is not ok, its recorded verification
// failed or a tamper finding is open.
// --limits prints the stated limits of §19 from internal/guard/limits.txt and reads no state (SEC-2).
func newGuardStatus(ctx context.Context, stdout, stderr io.Writer, b Build, code *int) *cobra.Command {
	return guardStatusCommand(ctx, stdout, stderr, b, code, time.Now)
}

func guardStatusCommand(ctx context.Context, stdout, stderr io.Writer, b Build, code *int, now func() time.Time) *cobra.Command {
	var asJSON, limits bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show the policy, each client's hook state and capability gaps, tamper findings and the log",
		Long: "Reads only local state (no network) and runs the tamper check. Prints the policy, each client's version, scope,\n" +
			"mode, hook state, last decision and capability gaps, the trusted repository policies, exceptions, pause,\n" +
			"tamper findings and the log line. Removes the trust entries of repositories that no longer exist.\n" +
			"The tampered line names the clients whose Guard registrations were changed or removed.\n" +
			"--json prints secruna.guard-status/v1. Exits 1 when an installed client is not ok or its recorded\n" +
			"verification failed, a tamper finding is open, or a part of the state cannot be read. A verification that\n" +
			"did not run is shown and does not change the exit code. --limits prints Guard's stated limits and nothing else.\n" +
			"On a device enrolled with the scheduled sync, it also runs launchctl, systemctl or schtasks to ask the\n" +
			"operating system whether the sync job is loaded; exits 1 when it is not.",
		Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			if limits {
				_, _ = io.WriteString(stdout, guard.Limits())
				return nil
			}
			home := secrunaHome()
			if home == "" {
				_, _ = io.WriteString(stderr, "secruna guard status: no home directory\n")
				*code = ExitUsage
				return nil
			}
			s := doctor.BuildStatus(ctx, statusOptionsAt(home, cmp.Or(b.Version, "0.0.0-dev"), now))
			out := doctor.RenderStatus(s)
			minimum := ""
			if held, err := controlclient.ReadHeld(ctx, home); err == nil {
				minimum = guardMinimumStatus(b.Version, held.Membership)
			}
			if minimum != "" {
				out += "guard_version: " + minimum + "\n"
			}
			// The clients whose Guard registrations changed or disappeared (§10.4, the tamper findings).
			var tampered []string
			for _, f := range s.Tamper.Findings {
				if f.State != "modified" && f.State != "removed" {
					continue
				}
				if f.Client != "" && !slices.Contains(tampered, f.Client) {
					tampered = append(tampered, f.Client)
				}
			}
			if len(tampered) > 0 {
				out += fmt.Sprintf("%-14s%s tampered or removed; run secruna guard apply to restore\n", "tampered", strings.Join(tampered, ", "))
			}
			timer := deviceTimer(ctx, home)
			if timer != "not_enrolled" {
				out += "sync_timer: " + timer + "\n"
			}
			if timer == "missing" {
				*code = ExitFindings
			}
			if asJSON {
				raw, err := s.JSON()
				if err == nil {
					raw, err = deviceStatusJSON(raw, timer)
					if err == nil && minimum != "" {
						var doc map[string]any
						if err = json.Unmarshal(raw, &doc); err == nil {
							doc["guard_version_status"] = minimum
							raw, err = json.Marshal(doc)
						}
					}
				}
				if err != nil {
					_, _ = io.WriteString(stderr, "secruna guard status: the status cannot be encoded\n")
					*code = ExitInternal
					return nil
				}
				out = string(raw)
			}
			_, _ = io.WriteString(stdout, out)
			if s.Failed() {
				*code = ExitFindings
			}
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "Print secruna.guard-status/v1")
	c.Flags().BoolVar(&limits, "limits", false, "Print Guard's stated limits (guard-runtime.md §19) and exit")
	return c
}

// statusOptions supplies the policy, the B.8 gaps, the B.10 verification, the tamper check of
// §10.4, the exceptions and the pause to doctor.BuildStatus.
func statusOptions(home, version string) doctor.StatusOptions {
	return statusOptionsAt(home, version, time.Now)
}

func statusOptionsAt(home, version string, now func() time.Time) doctor.StatusOptions {
	_, statErr := os.Stat(filepath.Join(home, "control", "device.json"))
	enrolled := !errors.Is(statErr, os.ErrNotExist) // unexaminable counts as enrolled, as deviceTimer
	return doctor.StatusOptions{
		Home: home, Version: version, Now: now, Tested: testedVersions(), Enrolled: enrolled,
		Policy: func(ctx context.Context) doctor.PolicyStatus {
			p := statusPolicy(ctx, home)
			if enrolled {
				statusPolicyAge(ctx, home, now(), &p)
			}
			return p
		},
		Device: func(ctx context.Context) doctor.DeviceStatus {
			id, revoked, err := controlclient.ReadRevocation(ctx, home)
			if err != nil {
				return doctor.DeviceStatus{}
			}
			return doctor.DeviceStatus{DeviceID: id, Revoked: &revoked}
		},
		Gaps: func(target, v string) []string {
			c, err := compile.Capabilities(target, v)
			if err != nil {
				return []string{"below_minimum_version"}
			}
			return c.Gaps
		},
		Managed: func(ctx context.Context, in doctor.Install) (string, error) {
			env, err := managedEnv()
			if err != nil {
				return "", err
			}
			for _, c := range apply.StaticChecks(ctx, env, apply.ManagedInput{Clients: []string{in.Client}, Scope: in.Scope}) {
				if c.Gap != "" {
					return c.Gap, nil
				}
			}
			return "", nil
		},
		Tamper: func(ctx context.Context) ([]doctor.TamperFinding, error) {
			userHome, _ := os.UserHomeDir()
			res, err := selfprotect.Check(ctx, selfprotect.Options{
				Home: home, UserHome: userHome, Trigger: selfprotect.TriggerStatus, Version: version, Now: now, NewID: eventlog.NewEventID,
				Settings: apply.TamperSettings(),
				Append: func(ctx context.Context, rec schema.Event) error {
					return appendGuardEvent(ctx, home, version, now, func(event.Envelope) (event.Record, error) { return rec, nil })
				},
			})
			if err != nil || res.Unassessed {
				return nil, errors.Join(err, errors.New("the tamper check did not run"))
			}
			out := make([]doctor.TamperFinding, 0, len(res.Findings))
			for _, f := range res.Findings {
				out = append(out, doctor.TamperFinding{Client: f.Client, Path: f.Path, Key: f.Key, State: f.State})
			}
			return out, nil
		},
		Exceptions: func(ctx context.Context) (doctor.ExceptionCounts, error) {
			layers, err := policyLayers(systemPolicyPath(), home)
			own, ownErr := state.ExceptionStore{Home: home}.Input(ctx)
			views, listErr := state.ListExceptions(append(layers, own...), now().UTC().Format(time.DateOnly))
			var n doctor.ExceptionCounts
			for _, v := range views {
				if v.Expired {
					n.Expired++
				} else {
					n.Active++
					n.ActiveList = append(n.ActiveList, doctor.ActiveException{ID: v.Exception.ID, Expires: v.Exception.Expires})
				}
			}
			return n, errors.Join(err, ownErr, listErr)
		},
		Pause: func(ctx context.Context) (*doctor.PauseStatus, error) {
			p, active, err := state.PauseStore{Home: home, Now: now}.Active(ctx)
			if err != nil || !active {
				return nil, err
			}
			return &doctor.PauseStatus{Until: p.Until.UTC().Format(time.RFC3339), Reason: p.Reason}, nil
		},
		// §12.1 item 4: status prunes the entries whose repository no longer exists, then lists the rest.
		Trust: func(ctx context.Context) (doctor.TrustStatus, error) {
			store := state.TrustStore{Home: home, Now: now}
			pruned, err := store.Prune(ctx)
			if err != nil {
				return doctor.TrustStatus{}, err
			}
			f, err := store.Load(ctx)
			userHome, _ := os.UserHomeDir()
			if resolved, rerr := filepath.EvalSymlinks(userHome); rerr == nil {
				userHome = resolved // the roots are stored resolved (state.NormaliseRoot)
			}
			t := doctor.TrustStatus{Pruned: len(pruned)}
			for _, e := range f.Entries {
				t.Entries = append(t.Entries, doctor.TrustedRepo{Root: state.DisplayRoot(userHome, e.RepoRoot), PolicySHA256: e.PolicySHA256})
			}
			return t, err
		},
	}
}

// statusPolicy is the policy member: the user policy compiled with its embedded tests, or on an enrolled
// device with a held bundle the effective policy of that bundle (§14.5), and the repository layer of the
// working directory with its trust state.
func statusPolicy(ctx context.Context, home string) doctor.PolicyStatus {
	if _, err := os.Stat(filepath.Join(home, "control", "bundle.dsse.json")); err == nil {
		return controlPolicy(ctx, home)
	}
	path := filepath.Join(home, "policy.yaml")
	c, err := compilePolicy(path)
	if err != nil {
		msg := err.Error()
		return doctor.PolicyStatus{LastError: &msg}
	}
	name := ""
	if data, err := os.ReadFile(path); err == nil { //nolint:gosec // G304: the designed policy path.
		if doc, err := policy.Parse(data, policy.Options{File: "policy.yaml", Layer: policy.LayerUser}); err == nil {
			name = doc.Name
		}
	}
	p := doctor.PolicyStatus{
		Name: name, PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), Source: "local",
		Layers: []doctor.LayerStatus{statusRepoLayer(ctx, home), {Layer: "user", State: "active"}},
	}
	if held, err := controlclient.ReadHeld(ctx, home); err == nil { // enrolled, no bundle yet: the last sync error
		p.SyncError = held.LastError
	}
	return p
}

// statusPolicyAge adds the maximum policy age of the held membership and the age by which the hook judges it
// (§14.5). Without a membership that verifies, an age within the limit is not assessed, never "not stale".
func statusPolicyAge(ctx context.Context, home string, now time.Time, p *doctor.PolicyStatus) {
	held, err := controlclient.ReadHeld(ctx, home)
	verified := err == nil && held.Membership != nil
	if verified && held.Membership.Policy != nil {
		p.MaxAgeHours = held.Membership.Policy.MaxAgeHours
	}
	age := state.ReadPolicyAge(ctx, home, now)
	if stale := age.Stale(); stale || verified {
		p.Stale = &stale
	}
	if age.Known {
		p.Age = &age.Age
	}
}

// statusRepoLayer is the repository layer of the working directory with its trust state.
func statusRepoLayer(ctx context.Context, home string) doctor.LayerStatus {
	repo := state.RepoUntrusted // unreadable: not trusted
	if wd, err := os.Getwd(); err == nil {
		repo, _ = state.TrustStore{Home: home}.RepoState(ctx, wd)
	}
	repo = map[string]string{state.RepoTrusted: "active", state.RepoAbsent: "absent"}[repo]
	return doctor.LayerStatus{Layer: "repo", State: cmp.Or(repo, "present_not_trusted")}
}

// controlPolicy is the policy member of the held, verified bundle: its version, its age (bundle_fetched_at,
// FR-4.4), the membership's validity and the last sync error. A bundle that cannot be read is not assessed.
func controlPolicy(ctx context.Context, home string) doctor.PolicyStatus {
	c, held, err := heldPolicy(ctx, home)
	if err != nil || c == nil {
		msg := "the Control bundle cannot be read or compiled"
		return doctor.PolicyStatus{LastError: &msg}
	}
	version := held.Bundle.BundleVersion
	p := doctor.PolicyStatus{PolicyHash: c.PolicyHash, Mode: string(c.PolicyMode), Source: "control", BundleVersion: &version, SyncError: held.LastError}
	if doc, err := policy.Parse([]byte(held.Stage.OrgPolicy.Content), policy.Options{File: "org", Layer: policy.LayerOrg}); err == nil {
		p.Name = doc.Name
	}
	if held.BundleFetchedAt != "" {
		p.BundleFetchedAt = &held.BundleFetchedAt
	}
	if held.Membership != nil {
		p.MembershipValidUntil = &held.Membership.ValidUntil
	}
	// The org and team layers are listed only while the hook decides by them, so that status never presents an
	// organisation rule as enforced that is not.
	if p.HookEnforced = heldStaged(ctx, home); p.HookEnforced {
		p.Layers = append(p.Layers, doctor.LayerStatus{Layer: "org", State: "active"})
		for _, d := range held.Stage.Overlays {
			p.Layers = append(p.Layers, doctor.LayerStatus{Layer: "team", Name: d.TeamName, State: "active"})
		}
	}
	user := "absent"
	if _, err := os.Stat(filepath.Join(home, "policy.yaml")); err == nil {
		user = "active"
	}
	p.Layers = append(p.Layers, statusRepoLayer(ctx, home), doctor.LayerStatus{Layer: "user", State: user})
	return p
}

// heldStaged reports whether the stage that sync recorded for the hook comes from the held bundle and membership.
// The caller has verified both; anything absent, unreadable or different counts as not staged.
func heldStaged(ctx context.Context, home string) bool {
	var index struct {
		Held struct {
			File       string `json:"file_sha256"`
			Bundle     string `json:"bundle"`
			Membership string `json:"membership"`
		} `json:"held"`
	}
	raw, err := readStateFile(ctx, home, "state/compiled/index.json")
	if err != nil || json.Unmarshal(raw, &index) != nil {
		return false
	}
	digest := func(name string) (string, bool) {
		raw, err := readStateFile(ctx, home, name)
		if errors.Is(err, os.ErrNotExist) {
			return "", true
		}
		var envelope struct {
			Payload []byte `json:"payload"`
		}
		if err != nil || json.Unmarshal(raw, &envelope) != nil {
			return "", false
		}
		return policy.Digest(envelope.Payload), true
	}
	bundleSum, bundleOK := digest("control/bundle.dsse.json")
	memberSum, memberOK := digest("control/membership.dsse.json")
	if !bundleOK || !memberOK || bundleSum == "" || index.Held.Bundle != bundleSum || index.Held.Membership != memberSum {
		return false
	}
	sum, ok := strings.CutPrefix(index.Held.File, "sha256:")
	if !ok || strings.ContainsAny(sum, `/\`) {
		return false
	}
	stage, err := readStateFile(ctx, home, "state/compiled/held-"+sum+".json")
	return err == nil && policy.Digest(stage) == index.Held.File
}

// readStateFile reads a file below home, at most 4 MiB, without following a link out of home.
func readStateFile(ctx context.Context, home, name string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	info, err := root.Stat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil, errors.New("state file unreadable or too large")
	}
	return root.ReadFile(name)
}

func guardMinimumStatus(version string, membership *bundle.Membership) string {
	if membership == nil {
		return ""
	}
	below, err := controlclient.BelowGuardMinimum(version, membership.Settings.MinGuardVersion)
	if err != nil {
		return "minimum Guard version not assessed"
	}
	if below {
		return "below the organisation's minimum"
	}
	return ""
}
