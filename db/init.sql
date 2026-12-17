-- 教材用の最小トークン発行・API サーバーの DB（非公式・架空データ・脆弱な main ブランチ）。
-- 利用者もクライアントも整数の連番の ID を持ち、値の範囲が重なる（クライアント 2 と利用者 2 など）。

CREATE ROLE lab_app LOGIN PASSWORD 'lab_app_demo_pass';

CREATE TABLE lab_meta (
    key   text PRIMARY KEY,
    value text NOT NULL
);

CREATE TABLE users (
    id              integer PRIMARY KEY,
    login           text NOT NULL UNIQUE,
    password_sha256 text NOT NULL,
    display_name    text NOT NULL,
    email           text NOT NULL,
    private_note    text NOT NULL,
    is_admin        boolean NOT NULL DEFAULT false
);

-- クライアントの識別子は、トークンの sub・aud に入る文字列のまま持つ。
-- 既存のクライアント（1・2）は整数の連番で登録されている。
CREATE TABLE clients (
    id            text PRIMARY KEY,
    name          text NOT NULL,
    secret_sha256 text NOT NULL,
    grant_types   text[] NOT NULL,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- 新しく登録するクライアントの整数の連番（利用者の ID と同じ範囲の値を払い出す）
CREATE SEQUENCE client_int_seq START WITH 3;

-- 発行したアクセストークンの記録。client_credentials で発行したトークンは user_id が NULL。
CREATE TABLE access_tokens (
    id         text PRIMARY KEY,
    client_id  text NOT NULL REFERENCES clients (id),
    user_id    integer REFERENCES users (id),
    revoked    boolean NOT NULL DEFAULT false,
    created_at timestamptz NOT NULL DEFAULT now(),
    expires_at timestamptz NOT NULL
);

-- アクセスの記録（誰が＝どの種別の主体が、どの API を呼び、許可されたか）。
-- principal_type：'user'（利用者として扱った）・'client'（マシン＝クライアントとして扱った）・'none'（主体なし）
-- トークンの値そのものは記録しない（token_id はトークンの ID＝jti）。
CREATE TABLE access_audit_logs (
    log_id         bigserial PRIMARY KEY,
    logged_at      timestamptz NOT NULL DEFAULT now(),
    route          text NOT NULL,
    principal_type text NOT NULL CHECK (principal_type IN ('user', 'client', 'none')),
    user_id        integer,
    client_id      text,
    token_id       text,
    decision       text NOT NULL CHECK (decision IN ('allow', 'deny')),
    reason         text
);

INSERT INTO lab_meta (key, value) VALUES ('seed', 'machine-token-v1');

-- 架空の利用者（パスワードはデモ用の固定値。README 参照）
INSERT INTO users (id, login, password_sha256, display_name, email, private_note, is_admin) VALUES
 (1, 'yamada', encode(sha256('lab-pass-yamada'::bytea), 'hex'), '山田 太郎', 'yamada@example.invalid',
  'LAB-NOTE-U1-8R2D 山田さんの架空メモ：振込先の変更手続きは来週（連絡先 090-0000-0001）', true),
 (2, 'sato',   encode(sha256('lab-pass-sato'::bytea), 'hex'),   '佐藤 花子', 'sato@example.invalid',
  'LAB-NOTE-U2-4M7Q 佐藤さんの架空メモ：面談の候補日と連絡先 090-0000-0002', false),
 (3, 'suzuki', encode(sha256('lab-pass-suzuki'::bytea), 'hex'), '鈴木 一郎', 'suzuki@example.invalid',
  'LAB-NOTE-U3-6T1W 鈴木さんの架空メモ：東京都サンプル区の打合せ（連絡先 090-0000-0003）', false);

-- 架空のクライアント（シークレットはデモ用の固定値。README 参照）
INSERT INTO clients (id, name, secret_sha256, grant_types) VALUES
 ('1', '社内ポータル（利用者のログイン用）', encode(sha256('lab-client-1-demo-secret'::bytea), 'hex'), ARRAY['password']),
 ('2', '業務アプリ連携（利用者のログインと夜間の集計バッチ）', encode(sha256('lab-client-2-demo-secret'::bytea), 'hex'),
  ARRAY['password', 'client_credentials']);

-- 欠陥（教材用）：アプリ用ロールが全テーブルの所有者で、監査記録の更新・削除もできる。
ALTER TABLE lab_meta OWNER TO lab_app;
ALTER TABLE users OWNER TO lab_app;
ALTER TABLE clients OWNER TO lab_app;
ALTER SEQUENCE client_int_seq OWNER TO lab_app;
ALTER TABLE access_tokens OWNER TO lab_app;
ALTER TABLE access_audit_logs OWNER TO lab_app;
