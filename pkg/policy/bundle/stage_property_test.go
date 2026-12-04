// Copyright 2026 ARNET IT Solutions
// SPDX-License-Identifier: Apache-2.0

package bundle

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
)

// TestStageSelectionProperty (policy-language C.9, FR-5.5, NFR-0.10): for generated bundles and users in
// several teams, stage selection is deterministic: the same teams in any order and with repetitions select the
// same stage, organisation document, overlays and mode; the stage is the first one listing one of the user's
// teams, otherwise the last; and the overlays are exactly those of the user's teams in that stage. The seed is
// fixed: the test uses no randomness of its own.
func TestStageSelectionProperty(t *testing.T) {
	t.Parallel()
	rng := rand.New(rand.NewPCG(314, 2026)) //nolint:gosec // G404: deterministic test generator, not a secret
	team := func(i int) string { return fmt.Sprintf("team_%026d", i) }
	doc := func(i int) string { return fmt.Sprintf("pv_%026d", i) }
	const teams, cases = 8, 2000
	multiTeamCases := 0
	for c := range cases {
		b := &Bundle{}
		for i := range 12 {
			b.Documents = append(b.Documents, Document{ID: doc(i)})
		}
		stages := 1 + rng.IntN(MaxStages)
		for s := range stages {
			st := Stage{OrgPolicy: doc(rng.IntN(12)), Overlays: map[string]string{}, Mode: []string{"observe", "enforce"}[rng.IntN(2)]}
			if s == stages-1 {
				st.Teams.All = true
			} else {
				for _, i := range rng.Perm(teams)[:1+rng.IntN(3)] {
					st.Teams.IDs = append(st.Teams.IDs, team(i))
				}
			}
			for _, i := range rng.Perm(teams)[:rng.IntN(4)] {
				st.Overlays[team(i)] = doc(rng.IntN(12))
			}
			b.Rollout = append(b.Rollout, st)
		}
		var user []string
		for _, i := range rng.Perm(teams)[:rng.IntN(5)] {
			user = append(user, team(i))
		}
		if len(user) > 1 {
			multiTeamCases++
		}

		got, ok := Select(b, user)
		if !ok {
			t.Fatalf("case %d: no stage", c)
		}

		// Reference: the first stage that lists one of the user's teams, otherwise the last.
		want := len(b.Rollout) - 1
		for s, st := range b.Rollout {
			if !st.Teams.All && slices.ContainsFunc(st.Teams.IDs, func(id string) bool { return slices.Contains(user, id) }) {
				want = s
				break
			}
		}
		st := b.Rollout[want]
		var overlays []string
		for _, id := range user {
			if d, ok := st.Overlays[id]; ok {
				overlays = append(overlays, d)
			}
		}
		var gotOverlays []string
		for _, d := range got.Overlays {
			gotOverlays = append(gotOverlays, d.ID)
		}
		slices.Sort(overlays)
		sortedGot := slices.Clone(gotOverlays)
		slices.Sort(sortedGot)
		if got.Index != want || got.Mode != st.Mode || got.OrgPolicy.ID != st.OrgPolicy || !slices.Equal(sortedGot, overlays) {
			t.Fatalf("case %d: got stage %d %s %s %v, want %d %s %s %v", c, got.Index, got.Mode, got.OrgPolicy.ID, gotOverlays,
				want, st.Mode, st.OrgPolicy, overlays)
		}

		// Permuted and repeated teams select exactly the same, overlays in the same order.
		shuffled := slices.Clone(user)
		rng.Shuffle(len(shuffled), func(i, j int) { shuffled[i], shuffled[j] = shuffled[j], shuffled[i] })
		shuffled = append(shuffled, user...)
		again, _ := Select(b, shuffled)
		if !reflect.DeepEqual(got, again) {
			t.Fatalf("case %d: selection depends on the order of the teams:\nfirst:    %+v\npermuted: %+v", c, got, again)
		}
	}
	if multiTeamCases < cases/4 {
		t.Fatalf("only %d of %d cases have users in several teams", multiTeamCases, cases)
	}
}
