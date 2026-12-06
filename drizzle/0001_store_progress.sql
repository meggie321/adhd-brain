ALTER TABLE adhd_users ADD COLUMN points INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE adhd_users ADD COLUMN training_seconds INTEGER NOT NULL DEFAULT 0;
--> statement-breakpoint
ALTER TABLE adhd_users ADD COLUMN owned_outfits_json TEXT NOT NULL DEFAULT '["default"]';
--> statement-breakpoint
ALTER TABLE adhd_users ADD COLUMN equipped_outfit TEXT NOT NULL DEFAULT 'default';
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS adhd_training_events (
  event_id TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES adhd_users(username) ON DELETE CASCADE,
  seconds INTEGER NOT NULL CHECK (seconds > 0 AND seconds <= 60),
  created_at TEXT NOT NULL,
  applied INTEGER NOT NULL DEFAULT 0
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS adhd_training_events_created ON adhd_training_events(created_at);
