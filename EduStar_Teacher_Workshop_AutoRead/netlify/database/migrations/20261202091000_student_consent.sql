ALTER TABLE es_users ADD COLUMN consent_version text, ADD COLUMN consent_at timestamptz;
CREATE TABLE es_student_consents (
 student_id uuid NOT NULL REFERENCES es_users(id) ON DELETE CASCADE,
 policy_version text NOT NULL,
 accepted_at timestamptz NOT NULL DEFAULT now(),
 policy_snapshot jsonb NOT NULL,
 age_14_plus boolean NOT NULL CHECK(age_14_plus),
 transfer_accepted boolean NOT NULL,
 PRIMARY KEY(student_id,policy_version)
);
