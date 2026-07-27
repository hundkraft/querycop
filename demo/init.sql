-- Querycop demo seed data.
-- A small, realistic SaaS-style schema so the demo query "DELETE FROM users;"
-- reads as an obviously dangerous production mistake.

CREATE TABLE IF NOT EXISTS users (
    id         SERIAL PRIMARY KEY,
    name       VARCHAR(100) NOT NULL,
    email      VARCHAR(255) UNIQUE NOT NULL,
    plan       VARCHAR(50) DEFAULT 'free',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS payments (
    id         SERIAL PRIMARY KEY,
    -- ON DELETE CASCADE matters for the demo: the walkthrough approves
    -- "DELETE FROM users;", and without the cascade Postgres rejects it with a
    -- foreign-key violation — making an approved query look like a failure.
    user_id    INTEGER REFERENCES users(id) ON DELETE CASCADE,
    amount_usd DECIMAL(10,2) NOT NULL,
    status     VARCHAR(20) DEFAULT 'paid',
    created_at TIMESTAMP DEFAULT NOW()
);

INSERT INTO users (name, email, plan) VALUES
    ('Alice Johnson', 'alice@acme.io',      'enterprise'),
    ('Bob Lee',       'bob@globex.com',     'pro'),
    ('Charlie Diaz',  'charlie@initech.co', 'pro'),
    ('Diana Prince',  'diana@umbrella.dev', 'free'),
    ('Evan Wright',   'evan@hooli.xyz',     'free');

INSERT INTO payments (user_id, amount_usd, status) VALUES
    (1, 4900.00, 'paid'),
    (2,  490.00, 'paid'),
    (3,  490.00, 'paid'),
    (4,    0.00, 'trialing');
