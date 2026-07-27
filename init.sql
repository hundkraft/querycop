-- DB Gatekeeper デモ用初期データ
CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    role VARCHAR(50) DEFAULT 'user',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS orders (
    id SERIAL PRIMARY KEY,
    user_id INTEGER REFERENCES users(id),
    amount DECIMAL(10,2) NOT NULL,
    status VARCHAR(20) DEFAULT 'pending',
    created_at TIMESTAMP DEFAULT NOW()
);

INSERT INTO users (name, email, role) VALUES
    ('Alice', 'alice@example.com', 'admin'),
    ('Bob', 'bob@example.com', 'user'),
    ('Charlie', 'charlie@example.com', 'user'),
    ('Diana', 'diana@example.com', 'manager'),
    ('Eve', 'eve@example.com', 'user');

INSERT INTO orders (user_id, amount, status) VALUES
    (1, 1500.00, 'completed'),
    (2, 250.50, 'pending'),
    (3, 89.99, 'completed'),
    (2, 3200.00, 'pending'),
    (4, 450.00, 'shipped');

-- テスト用ユーザーの作成
CREATE USER viewer WITH PASSWORD 'testpassword';
CREATE USER lead WITH PASSWORD 'testpassword';
CREATE USER dba WITH PASSWORD 'testpassword';

-- 権限の付与
GRANT SELECT ON ALL TABLES IN SCHEMA public TO viewer;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO viewer;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lead;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lead;

GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO dba;
GRANT ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA public TO dba;

