CREATE TABLE IF NOT EXISTS adhd_users (
  username TEXT PRIMARY KEY COLLATE NOCASE,
  password_salt TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  age INTEGER,
  wais INTEGER,
  consent_at TEXT NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  last_seen_at TEXT
);
--> statement-breakpoint
CREATE TABLE IF NOT EXISTS adhd_sessions (
  token_hash TEXT PRIMARY KEY,
  username TEXT NOT NULL REFERENCES adhd_users(username) ON DELETE CASCADE,
  expires_at TEXT NOT NULL,
  created_at TEXT NOT NULL
);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS adhd_sessions_expiry ON adhd_sessions(expires_at);
--> statement-breakpoint
CREATE INDEX IF NOT EXISTS adhd_users_last_seen ON adhd_users(last_seen_at);
