CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    email TEXT NOT NULL UNIQUE,
    plan TEXT NOT NULL DEFAULT 'free'
);

CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    amount_cents INTEGER NOT NULL
);

INSERT INTO users (email, plan) VALUES
    ('alice@qdx.dev', 'pro'),
    ('bob@qdx.dev', 'free')
ON CONFLICT (email) DO NOTHING;

INSERT INTO orders (user_id, amount_cents) VALUES
    (1, 4900),
    (2, 1900);

CREATE DATABASE analytics;

\c analytics

CREATE TABLE IF NOT EXISTS events (
    id SERIAL PRIMARY KEY,
    kind TEXT NOT NULL,
    total INTEGER NOT NULL
);

INSERT INTO events (kind, total) VALUES
    ('page_view', 120),
    ('query_run', 42);
