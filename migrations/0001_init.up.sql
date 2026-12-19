-- Schema enrollment is created by the anon-fb init script and owned by enroll_svc.
CREATE TABLE enrollment.participant_keys (
    sub          text        PRIMARY KEY,
    pk           bytea       NOT NULL UNIQUE,
    nonce        bytea       NOT NULL,
    sk_wrapped   bytea       NOT NULL,
    key_version  integer     NOT NULL,
    enrolled_at  timestamptz NOT NULL DEFAULT now()
);

-- round-service sees public keys only: the view has no secret column.
CREATE VIEW enrollment.public_keys AS
    SELECT sub, pk FROM enrollment.participant_keys;
GRANT SELECT ON enrollment.public_keys TO round_svc;
