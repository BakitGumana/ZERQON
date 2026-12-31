package cli

import (
	"context"
	"fmt"
	"time"

	"github.com/spf13/cobra"

	"github.com/BakitGumana/zerqon/internal/knowledge"
	"github.com/BakitGumana/zerqon/internal/redact"
	"github.com/BakitGumana/zerqon/internal/skills"
)

var skillOpts struct {
	campaign, attempt, dir string
	allowSecrets           bool
}

var skillCaptureCmd = &cobra.Command{
	Use:   "capture",
	Short: "Save an attempt that produced a finding as a reusable skill pack",
	RunE: func(cmd *cobra.Command, args []string) error {
		st, db, err := openEngineStore()
		if err != nil {
			return err
		}
		defer func() { _ = st.Close() }()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		snap, err := knowledge.New(knowledge.NewPostgresStore(db)).Snapshot(ctx, skillOpts.campaign)
		if err != nil {
			return err
		}
		sk, err := skillFromSnapshot(snap, skillOpts.attempt, skillOpts.allowSecrets, time.Now())
		if err != nil {
			return err
		}
		dir := skillOpts.dir
		if dir == "" {
			dir = skills.DirFromEnv()
		}
		path, err := skills.Persist(dir, sk)
		if err != nil {
			return err
		}
		fmt.Printf("skill written: %s\nIt names this engagement's target and findings - review it before sharing or committing.\n", path)
		return nil
	},
}

func skillFromSnapshot(snap *knowledge.Snapshot, attemptID string, allowSecrets bool, now time.Time) (skills.Skill, error) {
	for _, a := range snap.Attempts {
		if a.ID != attemptID {
			continue
		}
		var titles []string
		for _, f := range snap.Findings {
			if f.AttemptID == a.ID {
				titles = append(titles, f.Title)
				continue
			}
			for _, id := range a.FindingIDs {
				if id == f.ID {
					titles = append(titles, f.Title)
					break
				}
			}
		}
		if !a.Valid || len(titles) == 0 {
			return skills.Skill{}, fmt.Errorf("skill: attempt %s did not produce a finding - only a winning approach becomes a skill", attemptID)
		}
		sk, err := skills.SkillFromAttempt(skills.AttemptSkillInput{
			CampaignID: a.CampaignID, AttemptID: a.ID, Objective: a.Objective, Approach: a.Approach,
			Summary: a.Summary, Result: string(a.Result), Findings: titles,
		}, now)
		if err != nil {
			return sk, err
		}
		if hits := redact.Secrets(sk.Body); len(hits) > 0 && !allowSecrets {
			return skills.Skill{}, fmt.Errorf("skill: the attempt text contains %d possible secret(s) (%s) and packs are sent to the model - pass --allow-secrets to keep them", len(hits), hits[0].Rule)
		}
		return sk, nil
	}
	return skills.Skill{}, fmt.Errorf("skill: campaign has no attempt %s", attemptID)
}

func init() {
	f := skillCaptureCmd.Flags()
	f.StringVar(&skillOpts.campaign, "campaign", "", "campaign (task) id")
	f.StringVar(&skillOpts.attempt, "attempt", "", "attempt id")
	f.StringVar(&skillOpts.dir, "dir", "", "pack directory (default: ZERQON_SKILLS_DIR or templates/skills)")
	f.BoolVar(&skillOpts.allowSecrets, "allow-secrets", false, "keep credential-shaped strings in the pack")
	_ = skillCaptureCmd.MarkFlagRequired("campaign")
	_ = skillCaptureCmd.MarkFlagRequired("attempt")
	skillCmd := &cobra.Command{Use: "skill", Short: "Manage skill packs"}
	skillCmd.AddCommand(skillCaptureCmd)
	rootCmd.AddCommand(skillCmd)
}
