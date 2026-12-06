ALTER TABLE adhd_users ADD COLUMN equipped_hat TEXT NOT NULL DEFAULT '';
--> statement-breakpoint
UPDATE adhd_users SET owned_outfits_json = '["default"]', equipped_outfit = 'default', equipped_hat = '';
